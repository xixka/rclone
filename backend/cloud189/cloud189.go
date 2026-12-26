// Package cloud189 provides an interface to China Telecom's Cloud189
// (天翼云盘) personal and family cloud storage system.
package cloud189

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/rclone/rclone/backend/cloud189/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/dircache"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/multipart"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/readers"
	"github.com/rclone/rclone/lib/rest"
)

const (
	minSleep      = 20 * time.Millisecond
	maxSleep      = 5 * time.Second
	decayConstant = 2

	defaultListChunk         = 1000
	defaultUploadConcurrency = 3
	maxUploadConcurrency     = 32
	maxAuthRetries           = 2
	maxConflictRetries       = 3
	defaultBatchPollInterval = 300 * time.Millisecond

	// defaultUserAgent mimics a desktop browser so Cloud189 endpoints do not reject
	// requests carrying rclone's default "rclone/vX" User-Agent.
	defaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

	taskTypeDelete       = "DELETE"
	taskTypeClearRecycle = "CLEAR_RECYCLE"
	taskTypeMove         = "MOVE"
	taskTypeCopy         = "COPY"

	taskStatusInit     = 1
	taskStatusConflict = 2
	taskStatusRunning  = 3
	taskStatusComplete = 4

	dealWaySkip      = 1
	dealWayKeep      = 2
	dealWayOverwrite = 3
)

var (
	errBatchTaskConflict = errors.New("batch task conflict")
	errFileAlreadyExists = errors.New("file already exists")
)

// Register the cloud189 backend with rclone.
func init() {
	fs.Register(&fs.RegInfo{
		Name:        "cloud189",
		Description: "Cloud189 (China Telecom 天翼云盘)",
		Aliases:     []string{"189pc", "189cloud"},
		NewFs:       NewFs,
		Config:      Config,
		Options: []fs.Option{{
			Name: "user",
			Help: `China Telecom account username, phone number, or email.

Not required when access_token or refresh_token is provided directly.`,
		}, {
			Name:       "pass",
			Help:       "China Telecom account password.\n\nNot required when access_token or refresh_token is provided directly.",
			IsPassword: true,
			Sensitive:  true,
		}, {
			Name: "cloud_type",
			Help: `Type of Cloud189 drive to access.

Choose "personal" for personal cloud drive or "family" for family cloud drive.`,
			Default:  "personal",
			Advanced: true,
			Examples: []fs.OptionExample{{
				Value: "personal",
				Help:  "Personal Cloud Drive (个人云)",
			}, {
				Value: "family",
				Help:  "Family Cloud Drive (家庭云)",
			}},
		}, {
			Name: "family_id",
			Help: `Family cloud ID when cloud_type is set to "family".

Leave blank normally to auto-detect the default family group.`,
			Default:  "",
			Advanced: true,
		}, {
			Name: "root_folder_id",
			Help: `ID of the root folder.

Leave blank to use the default root ("-11" for personal cloud, "" for family cloud).`,
			Default:  "",
			Advanced: true,
		}, {
			Name: "access_token",
			Help: `OAuth access token for Cloud189.

Saved and refreshed automatically by rclone, or may be supplied directly instead of user/pass.`,
			Advanced:  true,
			Sensitive: true,
			Written:   true,
		}, {
			Name: "refresh_token",
			Help: `OAuth refresh token for Cloud189.

Saved and refreshed automatically by rclone, or may be supplied directly instead of user/pass.
Clear this field when switching accounts.`,
			Advanced:  true,
			Sensitive: true,
			Written:   true,
		}, {
			Name: "rapid_upload",
			Help: `Attempt rapid upload (秒传) using the source MD5 hash before uploading file data.

Cloud189 requires the source MD5 hash to check whether the file already exists on the server.
Rclone's copy/move pipeline normally computes the source MD5 for verification anyway, though
sources without a pre-computed hash (such as direct local reads or VFS writes) may be read
once to calculate it. A miss incurs no extra upload traffic and falls back to a normal chunked
upload. Set to false to skip rapid upload checks.`,
			Default:  true,
			Advanced: true,
		}, {
			Name: "upload_chunk_size",
			Help: `Chunk size for multipart stream uploads.

Must be between 100 KiB and 100 MiB (default 10 MiB).
Cloud189 expects its standard slice size based on file size (10 MiB, 20 MiB, then multiples
of 10 MiB from 50 MiB), so leaving this at the default is recommended; non-default values are
unverified against the live service. For very large files, rclone automatically increases the
slice size to stay within Cloud189's part-count limits.`,
			Default:  defaultChunkSize,
			Advanced: true,
		}, {
			Name: "upload_concurrency",
			Help: `Concurrency for chunked uploads (1-32).

Number of chunks of the same file uploaded in parallel.`,
			Default:  defaultUploadConcurrency,
			Advanced: true,
		}, {
			Name: "hard_delete",
			Help: `Permanently delete objects from the recycle bin after removal.

When false (the default), deleted files and folders are moved to the recycle bin.`,
			Default:  false,
			Advanced: true,
		}, {
			Name:     "list_chunk",
			Help:     "Number of entries to request per directory listing page (1-1000).",
			Default:  defaultListChunk,
			Advanced: true,
		}, {
			Name: "device_id",
			Help: `DEVICEID cookie issued after second-device SMS verification.

Saved automatically by rclone so subsequent logins avoid repeating SMS verification.`,
			Advanced:  true,
			Sensitive: true,
			Written:   true,
		}, {
			Name: "user_finger",
			Help: `Device fingerprint sent with login requests.

Generated and saved automatically when left blank.`,
			Advanced: true,
			Written:  true,
		}, {
			Name: "client_sn",
			Help: `Optional device serial number captured from the official Cloud189 PC client.

Leave blank if you do not have one.`,
			Advanced: true,
		}, {
			Name:     "jg_open_id",
			Help:     "Optional push identifier reported by the official Cloud189 PC client.",
			Advanced: true,
		}, {
			Name: "vcode",
			Help: `Image captcha verification code for non-interactive password login.

Normally not needed; run "rclone config" to complete captcha prompts interactively.`,
			Advanced:  true,
			Sensitive: true,
		}, {
			Name: "sms_code",
			Help: `SMS verification code for non-interactive second-device authentication.

Normally not needed; run "rclone config" to complete SMS verification interactively.`,
			Advanced:  true,
			Sensitive: true,
		}, {
			Name:     config.ConfigEncoding,
			Help:     config.ConfigEncodingHelp,
			Advanced: true,
			Default: (encoder.Display |
				encoder.EncodeBackSlash |
				encoder.EncodeSlash |
				encoder.EncodeInvalidUtf8 |
				encoder.EncodeCtl |
				encoder.EncodeDot),
		}},
	})
}

// Options defines the configuration for the cloud189 backend.
type Options struct {
	User              string               `config:"user"`
	Pass              string               `config:"pass"`
	CloudType         string               `config:"cloud_type"`
	FamilyID          string               `config:"family_id"`
	RootFolderID      string               `config:"root_folder_id"`
	AccessToken       string               `config:"access_token"`
	RefreshToken      string               `config:"refresh_token"`
	RapidUpload       bool                 `config:"rapid_upload"`
	UploadChunkSize   fs.SizeSuffix        `config:"upload_chunk_size"`
	UploadConcurrency int                  `config:"upload_concurrency"`
	HardDelete        bool                 `config:"hard_delete"`
	ListChunk         int                  `config:"list_chunk"`
	DeviceID          string               `config:"device_id"`
	UserFinger        string               `config:"user_finger"`
	ClientSn          string               `config:"client_sn"`
	JgOpenID          string               `config:"jg_open_id"`
	VCode             string               `config:"vcode"`
	SmsCode           string               `config:"sms_code"`
	Enc               encoder.MultiEncoder `config:"encoding"`
}

// Fs represents a remote Cloud189 drive.
type Fs struct {
	name              string
	root              string
	opt               Options
	familyID          string
	features          *fs.Features
	endpoints         endpoints
	httpClient        *http.Client
	srv               *rest.Client
	pacer             *fs.Pacer
	dirCache          *dircache.DirCache
	auth              *authManager
	batchPollInterval time.Duration
	keepAliveInterval time.Duration
	keepAliveStop     chan struct{}
	keepAliveOnce     sync.Once
}

// Object describes a file stored in Cloud189.
type Object struct {
	fs       *Fs
	remote   string
	id       string
	parentID string
	size     int64
	modTime  time.Time
	md5      string
}

// Check interfaces are satisfied.
var (
	_ fs.Fs              = (*Fs)(nil)
	_ fs.Purger          = (*Fs)(nil)
	_ fs.PutStreamer     = (*Fs)(nil)
	_ fs.Copier          = (*Fs)(nil)
	_ fs.Mover           = (*Fs)(nil)
	_ fs.DirMover        = (*Fs)(nil)
	_ fs.Abouter         = (*Fs)(nil)
	_ fs.UserInfoer      = (*Fs)(nil)
	_ fs.DirCacheFlusher = (*Fs)(nil)
	_ fs.OpenChunkWriter = (*Fs)(nil)
	_ fs.Shutdowner      = (*Fs)(nil)
	_ fs.Object          = (*Object)(nil)
	_ fs.IDer            = (*Object)(nil)
	_ fs.ParentIDer      = (*Object)(nil)
	_ dircache.DirCacher = (*Fs)(nil)
)

// isDefaultRcloneUserAgent reports whether ua is rclone's built-in default User-Agent.
// In package fs, config.go's init runs before version.go's init, so globalConfig.UserAgent
// starts as "rclone/" in tests/library use, whereas configflags populates "rclone/" + fs.Version
// in the full rclone binary. Treating empty, "rclone/", and "rclone/" + fs.Version as unset
// reliably replaces the default while still honoring any explicit --user-agent override.
func isDefaultRcloneUserAgent(ua string) bool {
	return ua == "" || ua == "rclone/" || ua == "rclone/"+fs.Version
}

// resolveUserAgent returns defaultUserAgent unless the user explicitly configured --user-agent.
func resolveUserAgent(ctx context.Context) string {
	if ci := fs.GetConfig(ctx); ci != nil && !isDefaultRcloneUserAgent(ci.UserAgent) {
		return ci.UserAgent
	}
	return defaultUserAgent
}

// newHTTPClient constructs an rclone HTTP client whose transport enforces the resolved
// Cloud189 User-Agent via SetRequestFilter (which runs after fshttp.Transport applies its
// default "rclone/vX" User-Agent header).
func newHTTPClient(ctx context.Context) *http.Client {
	ua := resolveUserAgent(ctx)
	c := fshttp.NewClient(ctx)
	if tr, ok := c.Transport.(*fshttp.Transport); ok {
		tr.SetRequestFilter(func(req *http.Request) {
			req.Header.Set("User-Agent", ua)
		})
	}
	return c
}

// NewFs constructs a new Cloud189 Fs from the name, root, and config map.
func NewFs(ctx context.Context, name, root string, m configmap.Mapper) (fs.Fs, error) {
	return newFsWithEndpoints(ctx, name, root, m, defaultEndpoints(), nil)
}

func newFsWithEndpoints(ctx context.Context, name, root string, m configmap.Mapper, ep endpoints, baseClient *http.Client) (fs.Fs, error) {
	opt := new(Options)
	if err := configstruct.Set(m, opt); err != nil {
		return nil, fmt.Errorf("failed to parse cloud189 config: %w", err)
	}

	if opt.CloudType == "" {
		opt.CloudType = "personal"
	}
	if opt.CloudType != "personal" && opt.CloudType != "family" {
		return nil, fmt.Errorf("invalid cloud_type %q: must be 'personal' or 'family'", opt.CloudType)
	}
	if opt.ListChunk <= 0 || opt.ListChunk > defaultListChunk {
		opt.ListChunk = defaultListChunk
	}
	if opt.UploadConcurrency <= 0 || opt.UploadConcurrency > maxUploadConcurrency {
		opt.UploadConcurrency = defaultUploadConcurrency
	}
	if opt.UploadChunkSize == 0 {
		opt.UploadChunkSize = defaultChunkSize
	}
	if opt.UploadChunkSize < minChunkSize || opt.UploadChunkSize > maxChunkSize {
		return nil, fmt.Errorf("upload_chunk_size %v out of bounds [%v, %v]", opt.UploadChunkSize, minChunkSize, maxChunkSize)
	}

	var plainPass string
	if opt.Pass != "" {
		var err error
		plainPass, err = obscure.Reveal(opt.Pass)
		if err != nil {
			return nil, fmt.Errorf("failed to reveal password: %w", err)
		}
	}

	root = strings.Trim(root, "/")
	root = opt.Enc.FromStandardPath(root)

	rootFolderID := opt.RootFolderID
	if opt.CloudType == "family" {
		if rootFolderID == "" || rootFolderID == personalRootFolderID {
			rootFolderID = ""
		}
	} else if rootFolderID == "" {
		rootFolderID = personalRootFolderID
	}

	ua := resolveUserAgent(ctx)
	httpClient := baseClient
	if httpClient == nil {
		httpClient = newHTTPClient(ctx)
	}
	srv := rest.NewClient(httpClient)
	srv.SetHeader("Accept", "application/json;charset=UTF-8")
	srv.SetHeader("User-Agent", ua)
	if ep.webURL != "" {
		srv.SetHeader("Referer", ep.webURL)
	}

	var initialSession *sessionState
	if opt.AccessToken != "" || opt.RefreshToken != "" {
		initialSession = &sessionState{
			accessToken:  opt.AccessToken,
			refreshToken: opt.RefreshToken,
		}
	}

	f := &Fs{
		name:       name,
		root:       root,
		opt:        *opt,
		familyID:   opt.FamilyID,
		endpoints:  ep,
		httpClient: httpClient,
		srv:        srv,
		pacer:      fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep), pacer.DecayConstant(decayConstant))),
		auth: newAuthManager(httpClient, ep, authConfig{
			user:       opt.User,
			pass:       plainPass,
			vcode:      opt.VCode,
			smsCode:    opt.SmsCode,
			deviceID:   opt.DeviceID,
			clientSn:   opt.ClientSn,
			jgOpenID:   opt.JgOpenID,
			userFinger: opt.UserFinger,
		}, initialSession, m),
		batchPollInterval: defaultBatchPollInterval,
	}
	f.auth.applyUserAgent(ua)

	if err := f.auth.authenticate(ctx); err != nil {
		return nil, err
	}

	if f.isFamily() && f.familyID == "" {
		detectedID, err := f.detectFamilyID(ctx)
		if err != nil {
			return nil, fmt.Errorf("failed to detect family_id: %w", err)
		}
		f.familyID = detectedID
	}

	f.dirCache = dircache.New(root, rootFolderID, f)
	f.features = (&fs.Features{
		CanHaveEmptyDirectories: true,
		CaseInsensitive:         false,
		DuplicateFiles:          false,
	}).Fill(ctx, f)

	// When root is non-empty, check whether it refers to a directory or a single file.
	// Skip probing for an empty root since the drive root is always a directory.
	if root != "" {
		err := f.dirCache.FindRoot(ctx, false)
		if err != nil {
			// Assume root might be a file; probe from a temporary Fs rooted at the parent path.
			newRoot, remote := dircache.SplitPath(root)
			tempF := &Fs{
				name:              f.name,
				root:              newRoot,
				opt:               f.opt,
				familyID:          f.familyID,
				features:          f.features,
				endpoints:         f.endpoints,
				httpClient:        f.httpClient,
				srv:               f.srv,
				pacer:             f.pacer,
				auth:              f.auth,
				batchPollInterval: f.batchPollInterval,
				keepAliveInterval: f.keepAliveInterval,
			}
			tempF.dirCache = dircache.New(newRoot, rootFolderID, tempF)
			_ = tempF.dirCache.FindRoot(ctx, false)

			if _, fileErr := tempF.NewObject(ctx, remote); fileErr == nil {
				f.dirCache = tempF.dirCache
				f.root = tempF.root
				return f, fs.ErrorIsFile
			}
			// Non-existent root must not return an error (e.g. fstests FsIsFileNotFound).
			return f, nil
		}
	}

	f.startKeepAlive()
	return f, nil
}

// Name returns the configured name of the remote.
func (f *Fs) Name() string {
	return f.name
}

// Root returns the root path of the remote.
func (f *Fs) Root() string {
	return f.root
}

// String returns a human-readable description of the remote.
func (f *Fs) String() string {
	kind := "personal"
	if f.isFamily() {
		kind = "family"
	}
	if f.root == "" {
		return fmt.Sprintf("Cloud189 %s root", kind)
	}
	return fmt.Sprintf("Cloud189 %s root '%s'", kind, f.root)
}

// Precision returns the modification time precision supported by Cloud189.
func (f *Fs) Precision() time.Duration {
	return fs.ModTimeNotSupported
}

// Hashes returns the hash algorithms supported by Cloud189.
func (f *Fs) Hashes() hash.Set {
	return hash.Set(hash.MD5)
}

// Features returns the optional features supported by this Fs.
func (f *Fs) Features() *fs.Features {
	return f.features
}

// isFamily reports whether this remote targets a Cloud189 family drive.
func (f *Fs) isFamily() bool {
	return f.opt.CloudType == "family"
}

// DirCacheFlush resets the directory cache.
func (f *Fs) DirCacheFlush() {
	f.dirCache.ResetRoot()
}

// signedCall executes a signed Cloud189 API request with optional encrypted query parameters
// and form body, automatically refreshing the session and retrying on session expiry.
func (f *Fs) signedCall(
	ctx context.Context,
	method, rawURL string,
	extraQuery url.Values,
	encryptedParams map[string]string,
	formBody url.Values,
	result any,
	isFamily bool,
) (*http.Response, error) {
	return f.signedCallWithHeaders(ctx, method, rawURL, extraQuery, nil, encryptedParams, formBody, result, isFamily)
}

func (f *Fs) signedCallWithHeaders(
	ctx context.Context,
	method, rawURL string,
	extraQuery url.Values,
	extraHeaders map[string]string,
	encryptedParams map[string]string,
	formBody url.Values,
	result any,
	isFamily bool,
) (*http.Response, error) {
	encodedForm := ""
	if len(formBody) > 0 {
		encodedForm = formBody.Encode()
	}

	var lastResp *http.Response
	var lastErr error

	for range maxAuthRetries {
		sess, gen := f.auth.snapshot()
		sessionKey, sessionSecret := sess.keysFor(isFamily)
		if sessionKey == "" || len(sessionSecret) < 16 {
			if err := f.auth.ensureSessionRefreshed(ctx, gen); err != nil {
				return nil, err
			}
			continue
		}

		encParams := ""
		if len(encryptedParams) > 0 {
			var err error
			encParams, err = encryptAES128ECB(encodeSortedParams(encryptedParams), sessionSecret)
			if err != nil {
				return nil, fmt.Errorf("failed to encrypt request params: %w", err)
			}
		}

		q := mergeQueryValues(clientSuffixParams(), extraQuery)
		if encParams != "" {
			q.Set("params", encParams)
		}

		gmtDate := time.Now().UTC().Format(http.TimeFormat)
		sig, err := signHMACSHA1(sessionSecret, sessionKey, method, rawURL, gmtDate, encParams)
		if err != nil {
			return nil, err
		}

		headers := map[string]string{
			"*Date":         gmtDate,
			"*SessionKey":   sessionKey,
			"*X-Request-ID": uuid.NewString(),
			"*Signature":    sig,
		}
		for k, v := range extraHeaders {
			headers["*"+k] = v
		}

		opts := rest.Opts{
			Method:       method,
			RootURL:      rawURL,
			Parameters:   q,
			ExtraHeaders: headers,
		}
		if encodedForm != "" {
			opts.ContentType = "application/x-www-form-urlencoded"
			opts.Body = strings.NewReader(encodedForm)
			opts.GetBody = func() (io.ReadCloser, error) {
				return io.NopCloser(strings.NewReader(encodedForm)), nil
			}
		}

		var resp *http.Response
		err = f.pacer.Call(func() (bool, error) {
			var callErr error
			resp, callErr = f.srv.Call(ctx, &opts)
			return shouldRetry(ctx, resp, callErr)
		})
		if err != nil {
			return resp, err
		}

		body, err := rest.ReadBody(resp)
		if err != nil {
			return resp, fmt.Errorf("failed to read response body: %w", err)
		}

		if isSessionExpiredBody(resp.StatusCode, body) {
			lastResp = resp
			lastErr = errors.New("session expired")
			if err := f.auth.ensureSessionRefreshed(ctx, gen); err != nil {
				return resp, fmt.Errorf("session expired and refresh failed: %w", err)
			}
			continue
		}

		if apiErr := api.ParseErrorResponse(resp.StatusCode, body); apiErr != nil && apiErr.HasError() {
			return resp, apiErr
		}

		if result != nil {
			trimmed := strings.TrimSpace(string(body))
			if trimmed != "" {
				if trimmed[0] == '<' {
					if err := xml.Unmarshal(body, result); err != nil {
						return resp, fmt.Errorf("failed to decode XML response: %w", err)
					}
				} else {
					if err := json.Unmarshal(body, result); err != nil {
						return resp, fmt.Errorf("failed to decode JSON response: %w", err)
					}
				}
			}
		}

		return resp, nil
	}

	if lastErr != nil {
		return lastResp, fmt.Errorf("request failed after session refresh retry: %w", lastErr)
	}
	return lastResp, errors.New("request failed: unable to obtain valid session")
}

// shouldRetry decides whether an HTTP call should be retried by the pacer.
func shouldRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if ctx.Err() != nil {
		return false, ctx.Err()
	}
	if err != nil {
		if errors.Is(err, api.ErrRefreshTokenFailed) {
			return false, err
		}
		if resp != nil && isRetryableStatus(resp.StatusCode) {
			return true, err
		}
		if apiErr, ok := err.(*api.Error); ok {
			if isRetryableStatus(apiErr.StatusCode) {
				return true, err
			}
			code := strings.ToLower(apiErr.ResCode.String() + " " + apiErr.Code.String() + " " + apiErr.ErrorCode.String())
			if strings.Contains(code, "toomanyrequests") || strings.Contains(code, "systembusy") || strings.Contains(code, "ratelimit") {
				return true, err
			}
		}
		return fserrors.ShouldRetry(err), err
	}
	if resp != nil && isRetryableStatus(resp.StatusCode) {
		return true, fmt.Errorf("HTTP status %d", resp.StatusCode)
	}
	return false, nil
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == 509 || (code >= 500 && code != http.StatusNotImplemented)
}

func isNotFoundError(err error) bool {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return errors.Is(err, fs.ErrorDirNotFound) || errors.Is(err, fs.ErrorObjectNotFound)
	}
	for _, code := range []string{"FileNotFound", "FolderNotFound", "FileNotExist", "FolderNotExist", "ParentNotExist"} {
		if apiErr.IsCode(code) {
			return true
		}
	}
	msg := strings.ToLower(apiErr.Error())
	return strings.Contains(msg, "filenotfound") || strings.Contains(msg, "foldernotfound") || strings.Contains(msg, "not exist")
}

func isAlreadyExistsError(err error) bool {
	var apiErr *api.Error
	if !errors.As(err, &apiErr) {
		return errors.Is(err, fs.ErrorDirExists) || errors.Is(err, errFileAlreadyExists)
	}
	return apiErr.IsCode("FileAlreadyExists")
}

// detectFamilyID queries Cloud189 for available family groups and picks the best matching familyId.
func (f *Fs) detectFamilyID(ctx context.Context) (string, error) {
	var resp api.FamilyInfoListResponse
	_, err := f.signedCall(ctx, http.MethodGet, f.endpoints.apiURL+"/family/manage/getFamilyList.action", nil, nil, nil, &resp, true)
	if err != nil {
		return "", err
	}
	if len(resp.FamilyInfoResp) == 0 {
		return "", errors.New("no family cloud groups found; set family_id explicitly")
	}
	sess, _ := f.auth.snapshot()
	loginName := ""
	if sess != nil {
		loginName = sess.loginName
	}
	for _, info := range resp.FamilyInfoResp {
		if loginName != "" && info.RemarkName != "" && strings.Contains(loginName, info.RemarkName) {
			return strconv.FormatInt(info.FamilyID, 10), nil
		}
	}
	return strconv.FormatInt(resp.FamilyInfoResp[0].FamilyID, 10), nil
}

// listFilesPage fetches a single page of folders and files from folderID.
func (f *Fs) listFilesPage(ctx context.Context, folderID string, pageNum, pageSize int) (*api.ListFilesResponse, error) {
	ep := f.endpoints.apiURL + "/listFiles.action"
	q := url.Values{
		"folderId":   {folderID},
		"fileType":   {"0"},
		"mediaAttr":  {"0"},
		"iconOption": {"5"},
		"pageNum":    {strconv.Itoa(pageNum)},
		"pageSize":   {strconv.Itoa(pageSize)},
		"recursive":  {"0"},
		"orderBy":    {"filename"},
		"descending": {"false"},
	}
	if f.isFamily() {
		ep = f.endpoints.apiURL + "/family/file/listFiles.action"
		q.Del("recursive")
		q.Set("familyId", f.familyID)
		q.Set("orderBy", "1")
	}

	var resp api.ListFilesResponse
	_, err := f.signedCall(ctx, http.MethodGet, ep, q, nil, nil, &resp, f.isFamily())
	if err != nil {
		if isNotFoundError(err) {
			return nil, fs.ErrorDirNotFound
		}
		return nil, fmt.Errorf("failed to list folder %q: %w", folderID, err)
	}
	return &resp, nil
}

// listAll fetches all pages of files and folders inside folderID.
func (f *Fs) listAll(ctx context.Context, folderID string, pageSize int) (folders []api.Folder, files []api.File, err error) {
	if pageSize <= 0 {
		pageSize = defaultListChunk
	}
	for pageNum := 1; ; pageNum++ {
		resp, err := f.listFilesPage(ctx, folderID, pageNum, pageSize)
		if err != nil {
			return nil, nil, err
		}
		pageCount := len(resp.FileListAO.FolderList) + len(resp.FileListAO.FileList)
		if resp.FileListAO.Count == 0 && pageCount == 0 {
			break
		}
		folders = append(folders, resp.FileListAO.FolderList...)
		files = append(files, resp.FileListAO.FileList...)
		if pageCount < pageSize {
			break
		}
	}
	return folders, files, nil
}

// FindLeaf implements dircache.DirCacher by looking up a subdirectory named leaf inside pathID.
func (f *Fs) FindLeaf(ctx context.Context, pathID, leaf string) (string, bool, error) {
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	folders, _, err := f.listAll(ctx, pathID, f.opt.ListChunk)
	if err != nil {
		return "", false, err
	}
	for _, folder := range folders {
		if api.UnescapeName(folder.Name) == encodedLeaf {
			return folder.ID.String(), true, nil
		}
	}
	return "", false, nil
}

// CreateDir implements dircache.DirCacher by creating a directory named leaf inside pathID.
func (f *Fs) CreateDir(ctx context.Context, pathID, leaf string) (string, error) {
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	ep := f.endpoints.apiURL + "/createFolder.action"
	q := url.Values{
		"folderName":     {encodedLeaf},
		"relativePath":   {""},
		"parentFolderId": {pathID},
	}
	if f.isFamily() {
		ep = f.endpoints.apiURL + "/family/file/createFolder.action"
		q.Del("parentFolderId")
		q.Set("familyId", f.familyID)
		q.Set("parentId", pathID)
	}

	var created api.Folder
	_, err := f.signedCall(ctx, http.MethodPost, ep, q, nil, nil, &created, f.isFamily())
	if err != nil {
		if isAlreadyExistsError(err) {
			if existingID, found, findErr := f.FindLeaf(ctx, pathID, leaf); findErr == nil && found {
				return existingID, nil
			}
			return "", fs.ErrorDirExists
		}
		return "", fmt.Errorf("failed to create folder %q: %w", leaf, err)
	}
	return created.ID.String(), nil
}

// List returns the directories and files in dir.
func (f *Fs) List(ctx context.Context, dir string) (fs.DirEntries, error) {
	dirID, err := f.dirCache.FindDir(ctx, dir, false)
	if err != nil {
		return nil, err
	}
	folders, files, err := f.listAll(ctx, dirID, f.opt.ListChunk)
	if err != nil {
		return nil, err
	}

	entries := make(fs.DirEntries, 0, len(folders)+len(files))
	for _, folder := range folders {
		name := f.opt.Enc.ToStandardName(api.UnescapeName(folder.Name))
		remote := path.Join(dir, name)
		modTime := folder.LastOpTime.Time()
		if modTime.IsZero() {
			modTime = folder.CreateDate.Time()
		}
		id := folder.ID.String()
		f.dirCache.Put(remote, id)
		entries = append(entries, fs.NewDir(remote, modTime).SetID(id).SetSize(0).SetItems(-1))
	}
	for _, file := range files {
		name := f.opt.Enc.ToStandardName(api.UnescapeName(file.Name))
		remote := path.Join(dir, name)
		entries = append(entries, f.newObjectFromAPI(remote, dirID, file))
	}
	return entries, nil
}

// NewObject locates the file at remote and returns an Object describing it.
func (f *Fs) NewObject(ctx context.Context, remote string) (fs.Object, error) {
	if remote == "" {
		return nil, fs.ErrorIsDir
	}
	leaf, dirID, err := f.dirCache.FindPath(ctx, remote, false)
	if err != nil {
		return nil, err
	}
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	_, files, err := f.listAll(ctx, dirID, f.opt.ListChunk)
	if err != nil {
		return nil, err
	}
	for _, file := range files {
		if api.UnescapeName(file.Name) == encodedLeaf {
			return f.newObjectFromAPI(remote, dirID, file), nil
		}
	}
	// Check if a directory with this name exists so we can return fs.ErrorIsDir.
	if _, found, findErr := f.FindLeaf(ctx, dirID, leaf); findErr == nil && found {
		return nil, fs.ErrorIsDir
	}
	return nil, fs.ErrorObjectNotFound
}

// Mkdir creates the directory at dir and any missing parent directories.
func (f *Fs) Mkdir(ctx context.Context, dir string) error {
	_, err := f.dirCache.FindDir(ctx, dir, true)
	return err
}

// Rmdir removes the empty directory at dir.
func (f *Fs) Rmdir(ctx context.Context, dir string) error {
	if dir == "" && f.root == "" {
		return fs.ErrorDirNotFound
	}
	dirID, err := f.dirCache.FindDir(ctx, dir, false)
	if err != nil {
		return err
	}
	page, err := f.listFilesPage(ctx, dirID, 1, 1)
	if err != nil {
		return err
	}
	if page.FileListAO.Count > 0 || len(page.FileListAO.FolderList) > 0 || len(page.FileListAO.FileList) > 0 {
		return fs.ErrorDirectoryNotEmpty
	}

	leaf := path.Base(dir)
	if dir == "" {
		leaf = path.Base(f.root)
	}
	if err := f.deleteObject(ctx, dirID, f.opt.Enc.FromStandardName(leaf), true); err != nil {
		return err
	}
	f.dirCache.FlushDir(dir)
	return nil
}

// Purge deletes a directory and all of its contents in a single server-side batch task.
func (f *Fs) Purge(ctx context.Context, dir string) error {
	if dir == "" && f.root == "" {
		return errors.New("can't purge root directory")
	}
	dirID, err := f.dirCache.FindDir(ctx, dir, false)
	if err != nil {
		return err
	}
	leaf := path.Base(dir)
	if dir == "" {
		leaf = path.Base(f.root)
	}
	if err := f.deleteObject(ctx, dirID, f.opt.Enc.FromStandardName(leaf), true); err != nil {
		return err
	}
	f.dirCache.FlushDir(dir)
	return nil
}

// createBatchTask starts an asynchronous Cloud189 batch task (DELETE, CLEAR_RECYCLE, MOVE, COPY).
func (f *Fs) createBatchTask(ctx context.Context, taskType, targetFolderID, targetFolderName string, tasks []api.BatchTaskInfo) (string, error) {
	taskJSON, err := json.Marshal(tasks)
	if err != nil {
		return "", fmt.Errorf("failed to marshal batch task infos: %w", err)
	}
	form := url.Values{
		"type":      {taskType},
		"taskInfos": {string(taskJSON)},
	}
	if targetFolderID != "" {
		form.Set("targetFolderId", targetFolderID)
	}
	if targetFolderName != "" {
		form.Set("targetFileName", f.opt.Enc.FromStandardName(targetFolderName))
	}
	if f.isFamily() && f.familyID != "" {
		form.Set("familyId", f.familyID)
	}

	var resp api.CreateBatchTaskResponse
	_, err = f.signedCall(ctx, http.MethodPost, f.endpoints.apiURL+"/batch/createBatchTask.action", nil, nil, form, &resp, f.isFamily())
	if err != nil {
		return "", fmt.Errorf("failed to create %s batch task: %w", taskType, err)
	}
	if resp.TaskID == "" {
		return "", fmt.Errorf("createBatchTask (%s) returned empty taskId", taskType)
	}
	return resp.TaskID, nil
}

func (f *Fs) checkBatchTask(ctx context.Context, taskType, taskID string) (*api.BatchTaskState, error) {
	form := url.Values{
		"type":   {taskType},
		"taskId": {taskID},
	}
	var state api.BatchTaskState
	_, err := f.signedCall(ctx, http.MethodPost, f.endpoints.apiURL+"/batch/checkBatchTask.action", nil, nil, form, &state, false)
	if err != nil {
		return nil, fmt.Errorf("failed to check %s batch task %s: %w", taskType, taskID, err)
	}
	return &state, nil
}

func (f *Fs) getConflictTaskInfo(ctx context.Context, taskType, taskID string) ([]api.BatchTaskInfo, error) {
	form := url.Values{
		"type":   {taskType},
		"taskId": {taskID},
	}
	var info api.BatchTaskConflictInfo
	_, err := f.signedCall(ctx, http.MethodPost, f.endpoints.apiURL+"/batch/getConflictTaskInfo.action", nil, nil, form, &info, false)
	if err != nil {
		return nil, err
	}
	return info.TaskInfos, nil
}

func (f *Fs) manageBatchTask(ctx context.Context, taskType, taskID, targetFolderID string, tasks []api.BatchTaskInfo) error {
	taskJSON, err := json.Marshal(tasks)
	if err != nil {
		return fmt.Errorf("failed to marshal conflict task infos: %w", err)
	}
	form := url.Values{
		"targetFolderId": {targetFolderID},
		"type":           {taskType},
		"taskId":         {taskID},
		"taskInfos":      {string(taskJSON)},
	}
	_, err = f.signedCall(ctx, http.MethodPost, f.endpoints.apiURL+"/batch/manageBatchTask.action", nil, nil, form, nil, false)
	if err != nil {
		return fmt.Errorf("failed to resolve conflict for %s batch task %s: %w", taskType, taskID, err)
	}
	return nil
}

// waitBatchTask polls checkBatchTask until the task completes, resolving conflicts with dealWay.
func (f *Fs) waitBatchTask(ctx context.Context, taskType, taskID, targetFolderID string, origTasks []api.BatchTaskInfo, dealWay int) error {
	pollInterval := f.batchPollInterval
	if pollInterval <= 0 {
		pollInterval = defaultBatchPollInterval
	}
	conflicts := 0

	for {
		state, err := f.checkBatchTask(ctx, taskType, taskID)
		if err != nil {
			return err
		}
		switch state.TaskStatus {
		case taskStatusConflict:
			conflicts++
			if conflicts > maxConflictRetries {
				return fmt.Errorf("%w: %s task %s exceeded maximum conflict retries", errBatchTaskConflict, taskType, taskID)
			}
			conflictTasks, err := f.getConflictTaskInfo(ctx, taskType, taskID)
			if err != nil || len(conflictTasks) == 0 {
				conflictTasks = slices.Clone(origTasks)
			}
			for i := range conflictTasks {
				conflictTasks[i].DealWay = dealWay
			}
			if err := f.manageBatchTask(ctx, taskType, taskID, targetFolderID, conflictTasks); err != nil {
				return err
			}
		case taskStatusComplete:
			if state.FailedCount > 0 {
				return fmt.Errorf("cloud189 %s batch task %s finished with %d failed item(s)", taskType, taskID, state.FailedCount)
			}
			return nil
		}

		timer := time.NewTimer(pollInterval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// deleteObject deletes a file or directory using a Cloud189 DELETE batch task,
// optionally clearing it from the recycle bin when hard_delete is enabled.
func (f *Fs) deleteObject(ctx context.Context, id, encodedName string, isFolder bool) error {
	task := api.BatchTaskInfo{
		FileID:   id,
		FileName: encodedName,
		IsFolder: api.BoolToInt(isFolder),
	}
	taskID, err := f.createBatchTask(ctx, taskTypeDelete, "", "", []api.BatchTaskInfo{task})
	if err != nil {
		return err
	}
	if err := f.waitBatchTask(ctx, taskTypeDelete, taskID, "", []api.BatchTaskInfo{task}, dealWayOverwrite); err != nil {
		return err
	}
	if f.opt.HardDelete {
		clearID, err := f.createBatchTask(ctx, taskTypeClearRecycle, "", "", []api.BatchTaskInfo{task})
		if err != nil {
			return err
		}
		if err := f.waitBatchTask(ctx, taskTypeClearRecycle, clearID, "", []api.BatchTaskInfo{task}, dealWayOverwrite); err != nil {
			return err
		}
	}
	return nil
}

// renameFile renames a file on Cloud189 and returns its updated metadata.
func (f *Fs) renameFile(ctx context.Context, fileID, newEncodedName string) (*api.RenameResponse, error) {
	method := http.MethodPost
	ep := f.endpoints.apiURL + "/renameFile.action"
	q := url.Values{
		"fileId":       {fileID},
		"destFileName": {newEncodedName},
	}
	if f.isFamily() {
		method = http.MethodGet
		ep = f.endpoints.apiURL + "/family/file/renameFile.action"
		q.Set("familyId", f.familyID)
	}

	var resp api.RenameResponse
	_, err := f.signedCall(ctx, method, ep, q, nil, nil, &resp, f.isFamily())
	if err != nil {
		if isAlreadyExistsError(err) {
			return nil, errFileAlreadyExists
		}
		return nil, fmt.Errorf("failed to rename file %q: %w", fileID, err)
	}
	return &resp, nil
}

// renameFolder renames a folder on Cloud189 and returns its updated metadata.
func (f *Fs) renameFolder(ctx context.Context, folderID, newEncodedName string) (*api.RenameResponse, error) {
	method := http.MethodPost
	ep := f.endpoints.apiURL + "/renameFolder.action"
	q := url.Values{
		"folderId":       {folderID},
		"destFolderName": {newEncodedName},
	}
	if f.isFamily() {
		method = http.MethodGet
		ep = f.endpoints.apiURL + "/family/file/renameFolder.action"
		q.Set("familyId", f.familyID)
	}

	var resp api.RenameResponse
	_, err := f.signedCall(ctx, method, ep, q, nil, nil, &resp, f.isFamily())
	if err != nil {
		if isAlreadyExistsError(err) {
			return nil, fs.ErrorDirExists
		}
		return nil, fmt.Errorf("failed to rename folder %q: %w", folderID, err)
	}
	return &resp, nil
}

// Move moves src to remote using Cloud189's server-side MOVE batch task (and rename if needed).
func (f *Fs) Move(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		fs.Debugf(src, "Can't move - not same remote type")
		return nil, fs.ErrorCantMove
	}
	if srcObj.fs.isFamily() != f.isFamily() || srcObj.fs.familyID != f.familyID {
		fs.Debugf(src, "Can't move across different cloud types or family groups")
		return nil, fs.ErrorCantMove
	}
	if srcObj.remote == remote && srcObj.fs == f {
		return srcObj, nil
	}

	srcLeaf, srcDirID, err := srcObj.fs.dirCache.FindPath(ctx, srcObj.remote, false)
	if err != nil {
		return nil, err
	}
	dstLeaf, dstDirID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return nil, err
	}

	encodedSrcLeaf := f.opt.Enc.FromStandardName(srcLeaf)
	encodedDstLeaf := f.opt.Enc.FromStandardName(dstLeaf)

	if srcDirID != dstDirID {
		dstDirName := dstDirName(f, remote)
		task := api.BatchTaskInfo{
			FileID:   srcObj.id,
			FileName: encodedSrcLeaf,
			IsFolder: 0,
		}
		taskID, err := f.createBatchTask(ctx, taskTypeMove, dstDirID, dstDirName, []api.BatchTaskInfo{task})
		if err != nil {
			return nil, err
		}
		if err := f.waitBatchTask(ctx, taskTypeMove, taskID, dstDirID, []api.BatchTaskInfo{task}, dealWayOverwrite); err != nil {
			return nil, err
		}
		srcObj.fs.dirCache.FlushDir(path.Dir(srcObj.remote))
	}

	dstObj := &Object{
		fs:       f,
		remote:   remote,
		id:       srcObj.id,
		parentID: dstDirID,
		size:     srcObj.size,
		modTime:  srcObj.modTime,
		md5:      srcObj.md5,
	}

	if encodedSrcLeaf != encodedDstLeaf {
		renamed, err := f.renameFile(ctx, srcObj.id, encodedDstLeaf)
		if err != nil {
			return nil, err
		}
		dstObj.applyRename(renamed)
	}

	return dstObj, nil
}

// DirMove moves the directory at srcRemote to dstRemote using server-side operations.
func (f *Fs) DirMove(ctx context.Context, src fs.Fs, srcRemote, dstRemote string) error {
	srcFs, ok := src.(*Fs)
	if !ok {
		fs.Debugf(srcFs, "Can't move directory - not same remote type")
		return fs.ErrorCantDirMove
	}
	if srcFs.isFamily() != f.isFamily() || srcFs.familyID != f.familyID {
		fs.Debugf(srcFs, "Can't move directory across different cloud types or family groups")
		return fs.ErrorCantDirMove
	}

	srcID, _, srcLeaf, dstDirID, dstLeaf, err := f.dirCache.DirMove(ctx, srcFs.dirCache, srcFs.root, srcRemote, f.root, dstRemote)
	if err != nil {
		return err
	}

	encodedSrcLeaf := f.opt.Enc.FromStandardName(srcLeaf)
	encodedDstLeaf := f.opt.Enc.FromStandardName(dstLeaf)

	dstDirName := dstDirName(f, dstRemote)
	task := api.BatchTaskInfo{
		FileID:   srcID,
		FileName: encodedSrcLeaf,
		IsFolder: 1,
	}
	taskID, err := f.createBatchTask(ctx, taskTypeMove, dstDirID, dstDirName, []api.BatchTaskInfo{task})
	if err != nil {
		return err
	}
	if err := f.waitBatchTask(ctx, taskTypeMove, taskID, dstDirID, []api.BatchTaskInfo{task}, dealWayOverwrite); err != nil {
		return err
	}

	if encodedSrcLeaf != encodedDstLeaf {
		if _, err := f.renameFolder(ctx, srcID, encodedDstLeaf); err != nil {
			return err
		}
	}

	srcFs.dirCache.FlushDir(srcRemote)
	return nil
}

// Copy copies src to remote using Cloud189's server-side COPY batch task.
func (f *Fs) Copy(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		fs.Debugf(src, "Can't copy - not same remote type")
		return nil, fs.ErrorCantCopy
	}
	if srcObj.fs.isFamily() != f.isFamily() || srcObj.fs.familyID != f.familyID {
		fs.Debugf(src, "Can't copy across different cloud types or family groups")
		return nil, fs.ErrorCantCopy
	}
	if srcObj.remote == remote && srcObj.fs == f {
		return nil, fmt.Errorf("can't copy %q to itself", remote)
	}

	srcLeaf, srcDirID, err := srcObj.fs.dirCache.FindPath(ctx, srcObj.remote, false)
	if err != nil {
		return nil, err
	}
	dstLeaf, dstDirID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return nil, err
	}

	encodedSrcLeaf := f.opt.Enc.FromStandardName(srcLeaf)
	encodedDstLeaf := f.opt.Enc.FromStandardName(dstLeaf)

	// When copying within the same directory under a new name, keep both files during copy
	// so the source object is never overwritten; we then rename the newly created copy.
	dealWay := dealWayOverwrite
	if srcDirID == dstDirID {
		dealWay = dealWayKeep
	}

	dstDirName := dstDirName(f, remote)
	task := api.BatchTaskInfo{
		FileID:   srcObj.id,
		FileName: encodedSrcLeaf,
		IsFolder: 0,
	}
	taskID, err := f.createBatchTask(ctx, taskTypeCopy, dstDirID, dstDirName, []api.BatchTaskInfo{task})
	if err != nil {
		return nil, err
	}
	if err := f.waitBatchTask(ctx, taskTypeCopy, taskID, dstDirID, []api.BatchTaskInfo{task}, dealWay); err != nil {
		return nil, err
	}

	copied, err := f.findCopiedFile(ctx, dstDirID, srcObj.id, encodedSrcLeaf, srcObj.size)
	if err != nil {
		return nil, fmt.Errorf("copy succeeded but failed to locate copied file: %w", err)
	}

	if api.UnescapeName(copied.Name) != encodedDstLeaf {
		renamed, err := f.renameFile(ctx, copied.ID.String(), encodedDstLeaf)
		if err != nil {
			return nil, err
		}
		return f.newObjectFromRename(remote, dstDirID, renamed, srcObj.size, srcObj.md5), nil
	}
	return f.newObjectFromAPI(remote, dstDirID, copied), nil
}

// findCopiedFile locates the newly created file in folderID after a server-side COPY task.
func (f *Fs) findCopiedFile(ctx context.Context, folderID, srcID, encodedSrcLeaf string, expectedSize int64) (api.File, error) {
	_, files, err := f.listAll(ctx, folderID, f.opt.ListChunk)
	if err != nil {
		return api.File{}, err
	}

	// Prefer a file with the expected name whose ID differs from srcID.
	for _, file := range files {
		if file.ID.String() != srcID && api.UnescapeName(file.Name) == encodedSrcLeaf {
			return file, nil
		}
	}
	// Fallback: if the server auto-renamed a same-directory copy (e.g. "name (1)"), pick the
	// newest file other than srcID whose size matches.
	var candidate api.File
	var found bool
	for _, file := range files {
		if file.ID.String() == srcID || file.Size != expectedSize {
			continue
		}
		if !found || file.CreateDate.Time().After(candidate.CreateDate.Time()) {
			candidate = file
			found = true
		}
	}
	if found {
		return candidate, nil
	}
	return api.File{}, fs.ErrorObjectNotFound
}

func dstDirPath(f *Fs, remote string) string {
	dir := path.Dir(remote)
	if dir == "." {
		return f.root
	}
	if f.root == "" {
		return dir
	}
	return path.Join(f.root, dir)
}

func dstDirName(f *Fs, remote string) string {
	dir := dstDirPath(f, remote)
	if dir == "" {
		return ""
	}
	return path.Base(dir)
}

// Put uploads a file to remote, updating it if it already exists.
func (f *Fs) Put(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	existingObj, err := f.NewObject(ctx, src.Remote())
	switch err {
	case nil:
		return existingObj, existingObj.Update(ctx, in, src, options...)
	case fs.ErrorObjectNotFound:
		return f.PutUnchecked(ctx, in, src, options...)
	default:
		return nil, err
	}
}

// PutStream uploads a file of unknown size to remote.
func (f *Fs) PutStream(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	return f.Put(ctx, in, src, options...)
}

// PutUnchecked creates and uploads a new object without checking for an existing file first.
func (f *Fs) PutUnchecked(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	o := &Object{
		fs:     f,
		remote: src.Remote(),
	}
	return o, o.Update(ctx, in, src, options...)
}

// sizedObjectInfo overrides Size() after spooling an unknown-length stream to a temporary file.
type sizedObjectInfo struct {
	fs.ObjectInfo
	size int64
}

func (s sizedObjectInfo) Size() int64 {
	return s.size
}

// tryRapidUpload attempts multi-part-hash-free rapid upload (秒传) via createUploadFile.action
// when the source already provides an MD5 hash. Returns fs.ErrorCantCopy / error on miss so
// callers can fall back transparently to chunked upload.
func (f *Fs) tryRapidUpload(ctx context.Context, remote string, size int64, srcMD5 string) (*api.CommitUploadFileResponse, error) {
	leaf, dirID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return nil, err
	}
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	upperMD5 := strings.ToUpper(srcMD5)

	ep := f.endpoints.apiURL + "/createUploadFile.action"
	var q url.Values
	var form url.Values
	if f.isFamily() {
		ep = f.endpoints.apiURL + "/family/file/createFamilyFile.action"
		q = url.Values{
			"familyId":     {f.familyID},
			"parentId":     {dirID},
			"fileMd5":      {upperMD5},
			"fileName":     {encodedLeaf},
			"fileSize":     {strconv.FormatInt(size, 10)},
			"resumePolicy": {"1"},
		}
	} else {
		form = url.Values{
			"parentFolderId": {dirID},
			"fileName":       {encodedLeaf},
			"size":           {strconv.FormatInt(size, 10)},
			"md5":            {upperMD5},
			"opertype":       {"3"},
			"flag":           {"1"},
			"resumePolicy":   {"1"},
			"isLog":          {"0"},
		}
	}

	var createResp api.CreateUploadFileResponse
	_, err = f.signedCall(ctx, http.MethodPost, ep, q, nil, form, &createResp, f.isFamily())
	if err != nil {
		return nil, err
	}
	if createResp.FileDataExists != 1 || createResp.FileCommitURL == "" {
		return nil, errors.New("rapid upload miss: file data does not exist in cloud")
	}

	commitMethod := http.MethodPost
	var commitQ url.Values
	var commitHeaders map[string]string
	var commitForm url.Values
	if f.isFamily() {
		// Family cloud rapid-upload commit passes ResumePolicy, UploadFileId, and FamilyId
		// as HTTP headers with no query parameters (matching the PC client protocol).
		commitHeaders = map[string]string{
			"ResumePolicy": "1",
			"UploadFileId": createResp.UploadFileID.String(),
			"FamilyId":     f.familyID,
		}
	} else {
		commitForm = url.Values{
			"opertype":     {"3"},
			"resumePolicy": {"1"},
			"uploadFileId": {createResp.UploadFileID.String()},
			"isLog":        {"0"},
		}
	}

	var commitResp api.CommitUploadFileResponse
	_, err = f.signedCallWithHeaders(ctx, commitMethod, createResp.FileCommitURL, commitQ, commitHeaders, nil, commitForm, &commitResp, f.isFamily())
	if err != nil {
		return nil, err
	}
	return &commitResp, nil
}

// streamMD5Key attaches a sequential file MD5 hash.Hash to ctx for Object.Update so
// multipart.UploadMultipart can upload chunks in parallel while still computing the exact
// whole-file MD5 required by commitMultiUploadFile.
type streamMD5Key struct{}

// OpenChunkWriter initializes a chunked stream upload and returns a ChunkWriter driven by
// rclone's multipart.UploadMultipart with pooled buffers and parallel chunk uploads.
func (f *Fs) OpenChunkWriter(ctx context.Context, remote string, src fs.ObjectInfo, options ...fs.OpenOption) (fs.ChunkWriterInfo, fs.ChunkWriter, error) {
	var info fs.ChunkWriterInfo
	size := src.Size()
	if size < 0 {
		return info, nil, errors.New("cloud189 OpenChunkWriter requires known file size")
	}

	leaf, dirID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return info, nil, err
	}
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	chunkSize := effectiveChunkSize(size, f.opt.UploadChunkSize)
	parts := uploadPartCount(size, chunkSize)

	streamHasher, _ := ctx.Value(streamMD5Key{}).(io.Writer)

	ep := f.endpoints.uploadURL + "/person/initMultiUpload"
	initParams := map[string]string{
		"parentFolderId": dirID,
		"fileName":       url.QueryEscape(encodedLeaf),
		"fileSize":       strconv.FormatInt(size, 10),
		"sliceSize":      strconv.FormatInt(chunkSize, 10),
	}
	if f.isFamily() {
		ep = f.endpoints.uploadURL + "/family/initMultiUpload"
		initParams["familyId"] = f.familyID
	}

	// Determine whether we have fileMd5/sliceMd5 before initMultiUpload (no lazyCheck) or
	// compute them while streaming and supply them at commitMultiUploadFile (lazyCheck=1).
	var (
		lazyCheck  bool
		preFileMD5 string
	)
	if size == 0 {
		// Zero-byte files require MD5 hashes up front in initMultiUpload.
		initParams["fileMd5"] = emptyFileMD5Hex
		initParams["sliceMd5"] = emptyFileMD5Hex
		preFileMD5 = emptyFileMD5Hex
	} else if parts == 1 {
		lazyCheck = true
		if f.opt.RapidUpload {
			if srcMD5, hashErr := src.Hash(ctx, hash.MD5); hashErr == nil && len(srcMD5) == 32 {
				upperMD5 := strings.ToUpper(srcMD5)
				initParams["fileMd5"] = upperMD5
				initParams["sliceMd5"] = upperMD5
				preFileMD5 = upperMD5
				lazyCheck = false
			}
		}
	} else if streamHasher == nil {
		// OpenChunkWriter was called directly (e.g. by multiThreadCopy) rather than via
		// Object.Update + UploadMultipart, and chunks may arrive out of order. Pre-compute
		// fileMd5 and sliceMd5 if src is readable so initMultiUpload gets exact hashes up front.
		if srcObj, ok := src.(fs.Object); ok {
			fileMD5, sliceMD5, hashErr := hashObjectSlices(ctx, srcObj, size, chunkSize)
			if hashErr != nil {
				return info, nil, fmt.Errorf("failed to compute upload hashes: %w", hashErr)
			}
			initParams["fileMd5"] = fileMD5
			initParams["sliceMd5"] = sliceMD5
			preFileMD5 = fileMD5
		} else {
			return info, nil, errors.New("cloud189 multi-part OpenChunkWriter requires either an fs.Object source or UploadMultipart stream")
		}
	} else {
		lazyCheck = true
	}

	if lazyCheck {
		initParams["lazyCheck"] = "1"
	}

	var initResp api.InitMultiUploadResponse
	_, err = f.signedCall(ctx, http.MethodGet, ep, nil, initParams, nil, &initResp, f.isFamily())
	if err != nil {
		return info, nil, fmt.Errorf("failed to initialize multipart upload: %w", err)
	}
	if initResp.Data.UploadFileID == "" {
		return info, nil, errors.New("initMultiUpload returned empty uploadFileId")
	}

	fs.Debugf(remote, "Initialized multipart upload: uploadFileId=%q size=%d chunkSize=%d parts=%d lazyCheck=%v fileDataExists=%d",
		initResp.Data.UploadFileID, size, fs.SizeSuffix(chunkSize), parts, lazyCheck, initResp.Data.FileDataExists)

	cw := &cloud189ChunkWriter{
		f:              f,
		o:              &Object{fs: f, remote: remote},
		uploadFileID:   initResp.Data.UploadFileID,
		fileDataExists: initResp.Data.FileDataExists == 1,
		lazyCheck:      lazyCheck,
		preFileMD5:     preFileMD5,
		streamHasher:   streamHasher,
		chunkSize:      chunkSize,
		size:           size,
		partCount:      parts,
		partMD5Uppers:  make([]string, parts+1),
		partSeen:       make([]bool, parts+1),
	}

	info = fs.ChunkWriterInfo{
		ChunkSize:         chunkSize,
		Concurrency:       f.opt.UploadConcurrency,
		LeavePartsOnError: false,
	}
	return info, cw, nil
}

// hashObjectSlices streams srcObj once to compute Cloud189's uppercase fileMd5 and sliceMd5.
func hashObjectSlices(ctx context.Context, srcObj fs.Object, size, chunkSize int64) (fileMD5, sliceMD5 string, err error) {
	rc, err := srcObj.Open(ctx)
	if err != nil {
		return "", "", err
	}
	defer fs.CheckClose(rc, &err)

	fileHasher := md5.New()
	parts := uploadPartCount(size, chunkSize)
	partHexList := make([]string, 0, parts)
	buf := make([]byte, 32*1024)

	remaining := size
	for remaining > 0 {
		toRead := min(chunkSize, remaining)
		partHasher := md5.New()
		n, copyErr := io.CopyBuffer(io.MultiWriter(fileHasher, partHasher), io.LimitReader(rc, toRead), buf)
		if copyErr != nil {
			return "", "", copyErr
		}
		if n != toRead {
			return "", "", fmt.Errorf("short read while hashing source: read %d of %d bytes", n, toRead)
		}
		partHexList = append(partHexList, strings.ToUpper(hex.EncodeToString(partHasher.Sum(nil))))
		remaining -= n
	}

	fileMD5 = strings.ToUpper(hex.EncodeToString(fileHasher.Sum(nil)))
	sliceMD5 = computeSliceDigest(fileMD5, partHexList)
	return fileMD5, sliceMD5, nil
}

type cloud189ChunkWriter struct {
	f              *Fs
	o              *Object
	uploadFileID   string
	fileDataExists bool
	lazyCheck      bool
	preFileMD5     string
	streamHasher   io.Writer
	chunkSize      int64
	size           int64
	partCount      int
	written        atomic.Int64

	mu            sync.Mutex
	partMD5Uppers []string
	partSeen      []bool
	committedFile struct {
		id      string
		size    int64
		md5     string
		modTime time.Time
	}
}

// WriteChunk computes the part MD5, requests a presigned upload URL, and PUTs the chunk bytes.
func (s *cloud189ChunkWriter) WriteChunk(ctx context.Context, chunkNumber int, reader io.ReadSeeker) (int64, error) {
	partNum := chunkNumber + 1
	if partNum < 1 || partNum > s.partCount {
		return 0, fmt.Errorf("unexpected chunk number %d (partCount=%d)", chunkNumber, s.partCount)
	}

	chunkLen, err := reader.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, fmt.Errorf("failed to determine chunk %d length: %w", partNum, err)
	}
	if s.fileDataExists {
		s.mu.Lock()
		s.partSeen[partNum] = true
		if partNum == 1 && s.preFileMD5 != "" {
			s.partMD5Uppers[partNum] = s.preFileMD5
		} else {
			s.partMD5Uppers[partNum] = emptyFileMD5Hex
		}
		s.mu.Unlock()
		s.written.Add(chunkLen)
		return chunkLen, nil
	}

	if _, err := reader.Seek(0, io.SeekStart); err != nil {
		return 0, fmt.Errorf("failed to rewind chunk %d for hashing: %w", partNum, err)
	}
	partHasher := md5.New()
	if _, err := io.Copy(partHasher, reader); err != nil {
		return 0, fmt.Errorf("failed to hash chunk %d: %w", partNum, err)
	}
	rawMD5 := partHasher.Sum(nil)
	md5HexUpper := strings.ToUpper(hex.EncodeToString(rawMD5))
	partInfo := fmt.Sprintf("%d-%s", partNum, base64.StdEncoding.EncodeToString(rawMD5))

	uploadInfo, err := s.f.getMultiUploadURL(ctx, s.uploadFileID, partNum, partInfo)
	if err != nil {
		return 0, err
	}

	reqURL, err := appendClientSuffixToURL(uploadInfo.RequestURL)
	if err != nil {
		return 0, err
	}
	extraHeaders := make(map[string]string, len(uploadInfo.Headers))
	for k, v := range uploadInfo.Headers {
		extraHeaders["*"+k] = v
	}

	opts := rest.Opts{
		Method:        http.MethodPut,
		RootURL:       reqURL,
		Body:          readers.NoCloser(reader),
		ContentLength: &chunkLen,
		ExtraHeaders:  extraHeaders,
		GetBody: func() (io.ReadCloser, error) {
			if _, seekErr := reader.Seek(0, io.SeekStart); seekErr != nil {
				return nil, seekErr
			}
			return io.NopCloser(reader), nil
		},
	}

	err = s.f.pacer.Call(func() (bool, error) {
		if _, seekErr := reader.Seek(0, io.SeekStart); seekErr != nil {
			return false, fmt.Errorf("failed to rewind chunk %d before upload: %w", partNum, seekErr)
		}
		resp, callErr := s.f.srv.Call(ctx, &opts)
		if callErr != nil {
			return shouldRetry(ctx, resp, callErr)
		}
		body, readErr := rest.ReadBody(resp)
		if readErr != nil {
			return shouldRetry(ctx, resp, readErr)
		}
		if apiErr := api.ParseErrorResponse(resp.StatusCode, body); apiErr != nil && apiErr.HasError() {
			return shouldRetry(ctx, resp, apiErr)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return shouldRetry(ctx, resp, fmt.Errorf("unexpected HTTP status %d uploading part %d", resp.StatusCode, partNum))
		}
		return false, nil
	})
	if err != nil {
		return 0, fmt.Errorf("failed to upload part %d: %w", partNum, err)
	}

	s.mu.Lock()
	s.partMD5Uppers[partNum] = md5HexUpper
	s.partSeen[partNum] = true
	s.mu.Unlock()

	s.written.Add(chunkLen)
	return chunkLen, nil
}

// Close commits the uploaded chunks with the computed fileMd5 and sliceMd5 digests.
func (s *cloud189ChunkWriter) Close(ctx context.Context) error {
	s.mu.Lock()
	partHexList := make([]string, s.partCount)
	for partNum := 1; partNum <= s.partCount; partNum++ {
		if !s.partSeen[partNum] {
			s.mu.Unlock()
			return fmt.Errorf("cannot commit upload: missing part %d of %d", partNum, s.partCount)
		}
		partHexList[partNum-1] = s.partMD5Uppers[partNum]
	}
	s.mu.Unlock()

	ep := s.f.endpoints.uploadURL + "/person/commitMultiUploadFile"
	commitParams := map[string]string{
		"uploadFileId": s.uploadFileID,
		"isLog":        "0",
		"opertype":     "3",
	}
	if s.f.isFamily() {
		ep = s.f.endpoints.uploadURL + "/family/commitMultiUploadFile"
		commitParams["familyId"] = s.f.familyID
	}

	var computedFileMD5 string
	if s.lazyCheck {
		if s.size == 0 {
			computedFileMD5 = emptyFileMD5Hex
		} else if s.partCount == 1 {
			computedFileMD5 = partHexList[0]
		} else if fh, ok := s.streamHasher.(interface{ Sum([]byte) []byte }); ok {
			computedFileMD5 = strings.ToUpper(hex.EncodeToString(fh.Sum(nil)))
		}
		sliceMD5Hex := computeSliceDigest(computedFileMD5, partHexList)
		commitParams["fileMd5"] = computedFileMD5
		commitParams["sliceMd5"] = sliceMD5Hex
		commitParams["lazyCheck"] = "1"
	}

	var commitResp api.CommitMultiUploadResponse
	_, err := s.f.signedCall(ctx, http.MethodGet, ep, nil, commitParams, nil, &commitResp, s.f.isFamily())
	if err != nil {
		return fmt.Errorf("failed to commit multipart upload: %w", err)
	}

	id := commitResp.File.UserFileID.String()
	if id == "" {
		id = s.uploadFileID
	}
	fileSize := commitResp.File.FileSize
	if fileSize == 0 && s.size > 0 {
		fileSize = s.size
	}
	fileMD5 := strings.ToLower(commitResp.File.FileMd5)
	if fileMD5 == "" && computedFileMD5 != "" {
		fileMD5 = strings.ToLower(computedFileMD5)
	}

	s.committedFile.id = id
	s.committedFile.size = fileSize
	s.committedFile.md5 = fileMD5
	s.committedFile.modTime = commitResp.File.CreateDate.Time()
	return nil
}

// Abort cleans up a failed chunked upload. Cloud189 expires uncommitted upload sessions automatically.
func (s *cloud189ChunkWriter) Abort(ctx context.Context) error {
	fs.Debugf(s.o.remote, "Aborted multipart upload %q", s.uploadFileID)
	return nil
}

type parsedUploadURL struct {
	RequestURL string
	Headers    map[string]string
}

func (f *Fs) getMultiUploadURL(ctx context.Context, uploadFileID string, partNum int, partInfo string) (*parsedUploadURL, error) {
	ep := f.endpoints.uploadURL + "/person/getMultiUploadUrls"
	if f.isFamily() {
		ep = f.endpoints.uploadURL + "/family/getMultiUploadUrls"
	}
	params := map[string]string{
		"uploadFileId": uploadFileID,
		"partInfo":     partInfo,
	}

	var resp api.UploadURLsResponse
	_, err := f.signedCall(ctx, http.MethodGet, ep, nil, params, nil, &resp, f.isFamily())
	if err != nil {
		return nil, fmt.Errorf("failed to get upload URL for part %d: %w", partNum, err)
	}

	key := fmt.Sprintf("partNumber_%d", partNum)
	data, ok := resp.UploadURLs[key]
	if !ok {
		for k, v := range resp.UploadURLs {
			if strings.TrimPrefix(k, "partNumber_") == strconv.Itoa(partNum) {
				data = v
				ok = true
				break
			}
		}
	}
	if !ok || data.RequestURL == "" {
		return nil, fmt.Errorf("upload URL response missing %s", key)
	}
	return &parsedUploadURL{
		RequestURL: data.RequestURL,
		Headers:    parseUploadHeaders(data.RequestHeader),
	}, nil
}

func appendClientSuffixToURL(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid upload URL %q: %w", rawURL, err)
	}
	q := parsed.Query()
	for k, vals := range clientSuffixParams() {
		if !q.Has(k) {
			q[k] = vals
		}
	}
	parsed.RawQuery = q.Encode()
	return parsed.String(), nil
}

// About returns Cloud189 storage quota and usage information.
func (f *Fs) About(ctx context.Context) (*fs.Usage, error) {
	var resp api.CapacityResponse
	_, err := f.signedCall(ctx, http.MethodGet, f.endpoints.apiURL+"/portal/getUserSizeInfo.action", nil, nil, nil, &resp, false)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch quota info: %w", err)
	}
	quota := resp.CloudCapacityInfo
	if f.isFamily() {
		quota = resp.FamilyCapacityInfo
	}
	return &fs.Usage{
		Total: fs.NewUsageValue(quota.TotalSize),
		Used:  fs.NewUsageValue(quota.UsedSize),
		Free:  fs.NewUsageValue(quota.FreeSize),
	}, nil
}

// UserInfo returns basic account metadata for the authenticated user.
func (f *Fs) UserInfo(ctx context.Context) (map[string]string, error) {
	var resp api.UserInfoResponse
	_, err := f.signedCall(ctx, http.MethodGet, f.endpoints.apiURL+"/getUserInfo.action", nil, nil, nil, &resp, false)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user info: %w", err)
	}
	info := map[string]string{}
	if resp.UserID != "" {
		info["Id"] = resp.UserID.String()
	}
	if resp.Nickname != "" {
		info["Name"] = resp.Nickname
	}
	if resp.LoginName != "" {
		info["LoginName"] = resp.LoginName
	}
	return info, nil
}

// ------------------------------------------------------------
// Object methods
// ------------------------------------------------------------

// Fs returns the parent Fs.
func (o *Object) Fs() fs.Info {
	return o.fs
}

// String returns a string representation of the Object.
func (o *Object) String() string {
	if o == nil {
		return "<nil>"
	}
	return o.remote
}

// Remote returns the remote path of the Object.
func (o *Object) Remote() string {
	return o.remote
}

// Size returns the size of the Object in bytes.
func (o *Object) Size() int64 {
	return o.size
}

// ModTime returns the last modification time of the Object.
func (o *Object) ModTime(ctx context.Context) time.Time {
	return o.modTime
}

// Hash returns the requested hash of the Object (MD5 is supported).
func (o *Object) Hash(ctx context.Context, ty hash.Type) (string, error) {
	if ty != hash.MD5 {
		return "", hash.ErrUnsupported
	}
	if o.md5 == "" {
		return "", nil
	}
	return strings.ToLower(o.md5), nil
}

// Storable reports whether this Object can be stored.
func (o *Object) Storable() bool {
	return true
}

// ID returns the Cloud189 file ID.
func (o *Object) ID() string {
	return o.id
}

// ParentID returns the Cloud189 parent folder ID.
func (o *Object) ParentID() string {
	return o.parentID
}

// SetModTime is not supported by Cloud189.
func (o *Object) SetModTime(ctx context.Context, t time.Time) error {
	return fs.ErrorCantSetModTime
}

// getDownloadURL obtains the download URL and resolves any single redirect to the final CDN URL.
func (o *Object) getDownloadURL(ctx context.Context) (string, error) {
	if o.id == "" {
		return "", errors.New("can't download - no id")
	}
	ep := o.fs.endpoints.apiURL + "/getFileDownloadUrl.action"
	q := url.Values{
		"fileId": {o.id},
		"dt":     {"3"},
		"flag":   {"1"},
	}
	if o.fs.isFamily() {
		ep = o.fs.endpoints.apiURL + "/family/file/getFileDownloadUrl.action"
		q.Del("dt")
		q.Del("flag")
		q.Set("familyId", o.fs.familyID)
	}

	var dlResp api.DownloadURLResponse
	_, err := o.fs.signedCall(ctx, http.MethodGet, ep, q, nil, nil, &dlResp, o.fs.isFamily())
	if err != nil {
		return "", fmt.Errorf("failed to get download URL: %w", err)
	}
	rawURL := strings.ReplaceAll(dlResp.FileDownloadURL, "&amp;", "&")
	if rawURL == "" {
		return "", errors.New("getFileDownloadUrl returned empty URL")
	}
	if strings.HasPrefix(o.fs.endpoints.apiURL, "https://") && strings.HasPrefix(rawURL, "http://") {
		rawURL = "https://" + strings.TrimPrefix(rawURL, "http://")
	}

	// Resolve the API redirect to the underlying CDN download URL without fetching the body.
	var redirectResp *http.Response
	opts := rest.Opts{
		Method:       http.MethodGet,
		RootURL:      rawURL,
		NoRedirect:   true,
		IgnoreStatus: true,
		NoResponse:   true,
	}
	err = o.fs.pacer.Call(func() (bool, error) {
		var callErr error
		redirectResp, callErr = o.fs.srv.Call(ctx, &opts)
		return shouldRetry(ctx, redirectResp, callErr)
	})
	if err != nil {
		return "", fmt.Errorf("failed to resolve download redirect: %w", err)
	}
	if redirectResp != nil && redirectResp.Body != nil {
		_ = redirectResp.Body.Close()
	}
	if redirectResp != nil && redirectResp.StatusCode >= 300 && redirectResp.StatusCode < 400 {
		if loc := redirectResp.Header.Get("Location"); loc != "" {
			baseParsed, baseErr := url.Parse(rawURL)
			locParsed, locErr := url.Parse(loc)
			if baseErr == nil && locErr == nil {
				rawURL = baseParsed.ResolveReference(locParsed).String()
			} else {
				rawURL = loc
			}
		}
	}
	return rawURL, nil
}

// Open opens the Object for reading, supporting HTTP Range requests when options specify a range.
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (io.ReadCloser, error) {
	downloadURL, err := o.getDownloadURL(ctx)
	if err != nil {
		return nil, err
	}

	fs.FixRangeOption(options, o.size)
	opts := rest.Opts{
		Method:  http.MethodGet,
		RootURL: downloadURL,
		Options: options,
	}

	var resp *http.Response
	err = o.fs.pacer.Call(func() (bool, error) {
		var callErr error
		resp, callErr = o.fs.srv.Call(ctx, &opts)
		return shouldRetry(ctx, resp, callErr)
	})
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusRequestedRangeNotSatisfiable {
			_ = resp.Body.Close()
			return nil, fs.ErrorObjectNotFound
		}
		return nil, fmt.Errorf("failed to download %q: %w", o.remote, err)
	}

	if err := rest.CheckContentRange(resp, options, o.size); err != nil {
		_ = resp.Body.Close()
		return nil, err
	}
	return resp.Body, nil
}

// Update uploads new content into o, supporting rapid upload and parallel chunked uploads.
func (o *Object) Update(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) error {
	remote := o.Remote()
	size := src.Size()

	// Cloud189's initMultiUpload requires knowing the file size up front; spool unknown-size streams
	// to a temporary file so streaming uploads (such as rclone rcat) work without high memory use.
	if size < 0 {
		tmpFile, err := os.CreateTemp("", "rclone-cloud189-upload-*")
		if err != nil {
			return fmt.Errorf("failed to create temporary file for unknown-size upload: %w", err)
		}
		tmpPath := tmpFile.Name()
		defer func() {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}()

		n, err := io.Copy(tmpFile, in)
		if err != nil {
			return fmt.Errorf("failed to spool unknown-size upload: %w", err)
		}
		if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
			return fmt.Errorf("failed to rewind spooled upload: %w", err)
		}
		size = n
		in = tmpFile
		src = sizedObjectInfo{ObjectInfo: src, size: size}
	}

	// For multi-part files when rapid_upload is enabled and a source MD5 hash is already known,
	// try server-side rapid upload first before streaming file bytes.
	if o.fs.opt.RapidUpload && size > 0 {
		chunkSize := effectiveChunkSize(size, o.fs.opt.UploadChunkSize)
		if size > chunkSize {
			if srcMD5, hashErr := src.Hash(ctx, hash.MD5); hashErr == nil && len(srcMD5) == 32 {
				committed, rapidErr := o.fs.tryRapidUpload(ctx, remote, size, srcMD5)
				if rapidErr == nil && committed != nil {
					o.id = committed.ID.String()
					o.size = committed.Size
					if o.size == 0 {
						o.size = size
					}
					o.md5 = strings.ToLower(committed.Md5)
					if o.md5 == "" {
						o.md5 = strings.ToLower(srcMD5)
					}
					o.modTime = committed.CreateDate.Time()
					return nil
				}
				fs.Debugf(remote, "Rapid upload skipped (%v); proceeding with chunked upload", rapidErr)
			}
		}
	}

	fileHasher := md5.New()
	uploadCtx := context.WithValue(ctx, streamMD5Key{}, fileHasher)
	chunkWriter, err := multipart.UploadMultipart(uploadCtx, src, io.TeeReader(in, fileHasher), multipart.UploadMultipartOptions{
		Open:        o.fs,
		OpenOptions: options,
	})
	if err != nil {
		return err
	}

	cw := chunkWriter.(*cloud189ChunkWriter)
	o.id = cw.committedFile.id
	o.size = cw.committedFile.size
	o.md5 = cw.committedFile.md5
	o.modTime = cw.committedFile.modTime
	return nil
}

// Remove deletes the Object from Cloud189.
func (o *Object) Remove(ctx context.Context) error {
	leaf := path.Base(o.remote)
	return o.fs.deleteObject(ctx, o.id, o.fs.opt.Enc.FromStandardName(leaf), false)
}

func (f *Fs) newObjectFromAPI(remote, parentID string, file api.File) *Object {
	modTime := file.LastOpTime.Time()
	if modTime.IsZero() {
		modTime = file.CreateDate.Time()
	}
	return &Object{
		fs:       f,
		remote:   remote,
		id:       file.ID.String(),
		parentID: parentID,
		size:     file.Size,
		modTime:  modTime,
		md5:      strings.ToLower(file.Md5),
	}
}

func (f *Fs) newObjectFromRename(remote, parentID string, resp *api.RenameResponse, fallbackSize int64, fallbackMD5 string) *Object {
	modTime := resp.LastOpTime.Time()
	if modTime.IsZero() {
		modTime = resp.CreateDate.Time()
	}
	size := resp.Size
	if size == 0 && fallbackSize > 0 {
		size = fallbackSize
	}
	fileMD5 := strings.ToLower(resp.MD5)
	if fileMD5 == "" {
		fileMD5 = strings.ToLower(fallbackMD5)
	}
	return &Object{
		fs:       f,
		remote:   remote,
		id:       resp.ID.String(),
		parentID: parentID,
		size:     size,
		modTime:  modTime,
		md5:      fileMD5,
	}
}

func (o *Object) applyRename(resp *api.RenameResponse) {
	if resp.ID != "" {
		o.id = resp.ID.String()
	}
	if resp.ParentID != "" {
		o.parentID = resp.ParentID.String()
	}
	if resp.Size > 0 {
		o.size = resp.Size
	}
	if resp.MD5 != "" {
		o.md5 = strings.ToLower(resp.MD5)
	}
	if !resp.LastOpTime.IsZero() {
		o.modTime = resp.LastOpTime.Time()
	} else if !resp.CreateDate.IsZero() {
		o.modTime = resp.CreateDate.Time()
	}
}

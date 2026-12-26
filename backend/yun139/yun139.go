// Package yun139 provides an interface to the China Mobile Yun139
// (移动云盘) personal cloud drive.
//
// The backend uses the web API of https://yun.139.com and only
// implements the personal cloud: the family, group, legacy personal
// and share clouds are not supported.
package yun139

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/dircache"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/rest"
)

const (
	minSleep      = 10 * time.Millisecond
	maxSleep      = 2 * time.Second
	decayConstant = 2 // bigger for slower decay, exponential

	// rootID is the parentFileId the personal cloud uses for its top
	// level folder
	rootID = "/"

	// listPageSize is the number of entries asked for per page of a listing
	listPageSize = 100
)

// client types which can be reported to the API, see the client_type option
const (
	clientTypeWeb = "web"
	clientTypePC  = "pc"
)

// defaultEncoding is deliberately conservative as the characters the
// service refuses aren't documented.
var defaultEncoding = (encoder.Display |
	encoder.EncodeBackSlash |
	encoder.EncodeInvalidUtf8 |
	encoder.EncodeLeftSpace |
	encoder.EncodeRightSpace |
	encoder.EncodeColon |
	encoder.EncodeDoubleQuote |
	encoder.EncodeQuestion |
	encoder.EncodeAsterisk |
	encoder.EncodeLtGt |
	encoder.EncodePipe)

// Register with Fs
func init() {
	fs.Register(&fs.RegInfo{
		Name:        "yun139",
		Description: "Yun139 (China Mobile 移动云盘)",
		Aliases:     []string{"139yun", "139"},
		NewFs:       NewFs,
		Config:      Config,
		Options: []fs.Option{{
			Name: "user",
			Help: `China Mobile phone number.

Used to log in when there is no authorization yet, or when the one
there is can't be refreshed.`,
			Sensitive: true,
		}, {
			Name: "pass",
			Help: `Password of the China Mobile account.

Only used together with user.`,
			IsPassword: true,
		}, {
			Name: "authorization",
			Help: `Authorization token.

This can be used on its own, instead of user and pass. It is the
value of the "Authorization" header the web page sends to the API,
without the "Basic " prefix: see the docs for how to get it. rclone
refreshes it when it is about to run out and saves the result, and
sets it after a user and pass login.`,
			Sensitive: true,
			Written:   true,
		}, {
			Name: "sms_code",
			Help: `SMS verification code.

139 Mail sometimes wants a login from a device it doesn't know to be
confirmed with a code it sends by SMS. When that happens rclone
fails with a message asking for the code: pass it here and run the
same command again, or answer the question of "rclone config
reconnect". The code is used once and then forgotten.`,
			Sensitive: true,
			Advanced:  true,
			Written:   true,
		}, {
			Name:      "mail_cookies",
			Help:      "Cookies of mail.10086.cn from the last login - set automatically.",
			Hide:      fs.OptionHideBoth,
			Sensitive: true,
			Written:   true,
		}, {
			Name: "user_domain_id",
			Help: `ID of the user domain, needed by "rclone about".

It is set by the user and password login. When logging in with an
authorization only, copy the value of the ud_id cookie of
yun.139.com here.`,
			Advanced: true,
			Written:  true,
		}, {
			Name:     "root_folder_id",
			Help:     "ID of the root folder.\n\nLeave blank normally to use the top level folder. Fill in to use a different folder as the root.",
			Advanced: true,
			Default:  rootID,
		}, {
			Name:     "client_type",
			Help:     "Client type reported to the API.\n\nThe web client can upload files of up to 50 GiB, the pc client up to 500 GiB. Anything else, uploads and downloads alike, is the same with both.",
			Advanced: true,
			Default:  clientTypeWeb,
			Examples: []fs.OptionExample{{
				Value: clientTypeWeb,
				Help:  "Web client, files of up to 50 GiB",
			}, {
				Value: clientTypePC,
				Help:  "PC client, files of up to 500 GiB",
			}},
		}, {
			Name: "upload_chunk_size",
			Help: `Size of the parts of uploads.

Files are uploaded in parts of this size. It has to be between 1 MiB
and 2 GiB, and it is enlarged when a file would otherwise need more
than 1000 parts.

Use 0 for the default, which is 100 MiB, or 512 MiB for files of
30 GiB and above. Each part in flight takes this much memory.`,
			Default:  fs.SizeSuffix(0),
			Advanced: true,
		}, {
			Name: "upload_concurrency",
			Help: `Number of parts to upload at the same time.

Each part in flight takes upload_chunk_size of memory. The parts are
uploaded in order with the default of 1: it isn't known whether the
service accepts them out of order. 0 is the default.`,
			Default:  1,
			Advanced: true,
		}, {
			Name: "rapid_upload",
			Help: `Use rapid upload.

When the service already has a file with the SHA-256 of the file
being uploaded it creates it without transferring anything. The
SHA-256 has to be known before the upload starts: it is taken from
the source when the source knows it, else the content is read once
more to hash it, or spooled to a temporary file when it can't be
read twice.

Switch this off to always transfer the content. That relies on the
service accepting an upload without a content hash, which hasn't
been verified.`,
			Default:  true,
			Advanced: true,
		}, {
			Name:     config.ConfigEncoding,
			Help:     config.ConfigEncodingHelp,
			Advanced: true,
			Default:  defaultEncoding,
		}},
	})
}

// Options defines the configuration for this backend
type Options struct {
	User              string               `config:"user"`
	Pass              string               `config:"pass"`
	Authorization     string               `config:"authorization"`
	SMSCode           string               `config:"sms_code"`
	MailCookies       string               `config:"mail_cookies"`
	UserDomainID      string               `config:"user_domain_id"`
	RootFolderID      string               `config:"root_folder_id"`
	ClientType        string               `config:"client_type"`
	UploadChunkSize   fs.SizeSuffix        `config:"upload_chunk_size"`
	UploadConcurrency int                  `config:"upload_concurrency"`
	RapidUpload       bool                 `config:"rapid_upload"`
	Enc               encoder.MultiEncoder `config:"encoding"`
}

// validate checks the options are consistent
func (opt *Options) validate() error {
	switch opt.ClientType {
	case "", clientTypeWeb, clientTypePC: // "" is the default
	default:
		return fmt.Errorf("yun139: unknown client_type %q: use %q or %q", opt.ClientType, clientTypeWeb, clientTypePC)
	}
	if opt.UploadConcurrency < 0 {
		return fmt.Errorf("yun139: upload_concurrency must be at least 1, or 0 for the default, not %d", opt.UploadConcurrency)
	}
	if err := checkUploadChunkSize(opt.UploadChunkSize); err != nil {
		return err
	}
	if cookies := strings.TrimSpace(opt.MailCookies); cookies != "" && len(parseCookieHeader(cookies).cookies) == 0 {
		return errors.New(`yun139: mail_cookies is malformed: expected "name=value; name=value"`)
	}
	return nil
}

// endpoints are the hosts of the services the backend talks to. They
// are fields of Fs so that the tests can point them at a local server.
type endpoints struct {
	cloudAPI     string // host of the personal cloud, found with the route policy
	userAPI      string // route policy, third party login and disk quota
	tokenRefresh string // authorization token refresh
	mailLogin    string // 139 Mail password login
	mailSMS      string // 139 Mail SMS verification
	mailArtifact string // 139 Mail artifact exchange
}

// defaultEndpoints returns the hosts of the services
func defaultEndpoints() endpoints {
	return endpoints{
		userAPI:      "https://user-njs.yun.139.com/user",
		tokenRefresh: "https://aas.caiyun.feixin.10086.cn:443/tellin/authTokenRefresh.do",
		mailLogin:    "https://mail.10086.cn/Login/Login.ashx",
		mailSMS:      "https://mail.10086.cn/s",
		mailArtifact: "https://smsrebuild1.mail.10086.cn/setting/s",
	}
}

// Fs represents a Yun139 personal cloud
type Fs struct {
	name     string             // name of this remote
	root     string             // root path in the remote
	opt      *Options           // parsed options
	features *fs.Features       // optional features
	srv      *rest.Client       // the connection to the API
	loginSrv *rest.Client       // the connection to the login endpoints
	pacer    *fs.Pacer          // pacer for API calls
	dirCache *dircache.DirCache // Map of directory path to directory id
	m        configmap.Mapper   // config mapper for saving credentials
	ep       endpoints          // hosts of the services

	renewMu sync.Mutex // serializes renewing the authorization and guards cookies
	cookies cookieJar  // cookies of mail.10086.cn set while logging in

	copyMu    sync.Mutex              // guards copyLocks
	copyLocks map[copyKey]*sync.Mutex // a lock for the copies of files of one size into one folder

	tokenMu       sync.RWMutex // guards the token fields below
	authorization string       // Basic credentials without the "Basic " prefix
	account       string       // the account the credentials belong to
	expiry        time.Time    // when the authorization expires; zero if unknown
	userDomainID  string       // needed for the disk quota
	generation    uint64       // how many times the authorization has been renewed
	renewFailedAt time.Time    // when renewing the authorization last failed
	renewErr      error        // why it failed, while renewFailedAt is recent
}

// Object describes a Yun139 object
type Object struct {
	fs          *Fs       // what this object is part of
	remote      string    // The remote path
	hasMetaData bool      // whether info below has been set
	size        int64     // size of the object
	modTime     time.Time // modification time of the object
	id          string    // ID of the object
	sha256      string    // SHA-256 of the content, if it is known
}

// ------------------------------------------------------------
// Constructors

// newAuthClient makes an Fs which is able to log in and to call the
// API. NewFs and the config wizard share it.
func newAuthClient(ctx context.Context, name, root string, m configmap.Mapper, opt *Options) (*Fs, error) {
	srv, loginSrv := newHTTPClients(ctx)
	f := &Fs{
		name:     name,
		root:     root,
		opt:      opt,
		srv:      srv,
		loginSrv: loginSrv,
		pacer: fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(minSleep), pacer.MaxSleep(maxSleep),
			pacer.DecayConstant(decayConstant))),
		m:       m,
		ep:      defaultEndpoints(),
		cookies: parseCookieHeader(opt.MailCookies),
	}
	f.dirCache = dircache.New(root, f.rootID(), f)

	// The token may have been pasted with a "Basic " prefix or in
	// another flavour of base64: use the form it is sent in
	if saved := strings.TrimSpace(opt.Authorization); saved != "" {
		parsed, err := parseAuthorization(saved)
		if err != nil {
			return nil, err
		}
		f.authorization = parsed.encode()
		f.account = parsed.account
		f.expiry = parsed.expiry
		f.opt.Authorization = f.authorization
	}
	f.userDomainID = strings.TrimSpace(opt.UserDomainID)
	return f, nil
}

// rootID returns the ID of the folder rclone starts from
func (f *Fs) rootID() string {
	if f.opt.RootFolderID == "" {
		return rootID
	}
	return f.opt.RootFolderID
}

// parsePath parses a yun139 'url'
func parsePath(path string) (root string) {
	root = strings.Trim(path, "/")
	return
}

// NewFs constructs an Fs from the path, container:path
func NewFs(ctx context.Context, name, root string, m configmap.Mapper) (fs.Fs, error) {
	// Parse config into Options struct
	opt := new(Options)
	err := configstruct.Set(m, opt)
	if err != nil {
		return nil, err
	}
	err = opt.validate()
	if err != nil {
		return nil, err
	}

	f, err := newClient(ctx, name, parsePath(root), m, opt)
	if err != nil {
		return nil, err
	}

	f.features = (&fs.Features{
		CaseInsensitive:         false,
		DuplicateFiles:          false,
		ReadMimeType:            false,
		WriteMimeType:           false,
		CanHaveEmptyDirectories: true,
	}).Fill(ctx, f)

	// Log in, and find the host which serves the personal cloud
	err = f.ensureAuthorization(ctx, false, 0)
	if err != nil {
		return nil, err
	}
	err = f.queryRoutePolicy(ctx)
	if err != nil {
		return nil, err
	}

	// Find the current root
	err = f.dirCache.FindRoot(ctx, false)
	if err != nil {
		// Assume it is a file: look it up under its parent, which
		// means starting the directory cache there
		newRoot, remote := dircache.SplitPath(f.root)
		dirCache := f.dirCache
		f.dirCache = dircache.New(newRoot, f.rootID(), f)
		fileErr := f.dirCache.FindRoot(ctx, false)
		if fileErr == nil {
			_, fileErr = f.NewObject(ctx, remote)
		}
		if fileErr == nil {
			f.root = newRoot
			return f, fs.ErrorIsFile
		}
		f.dirCache = dirCache
	}
	return f, nil
}

// queryRoutePolicy finds the host of the personal cloud for the account
func (f *Fs) queryRoutePolicy(ctx context.Context) error {
	_, account := f.token()
	if account == "" {
		return errors.New("yun139: no account to find the personal cloud for")
	}
	var req api.RoutePolicyRequest
	req.UserInfo.UserType = 1
	req.UserInfo.AccountType = 1
	req.UserInfo.AccountName = account
	req.ModAddrType = 1
	var resp api.RoutePolicyResponse
	err := f.callJSON(ctx, f.ep.userAPI+"/route/qryRoutePolicy", true, &req, &resp)
	if err != nil {
		return fmt.Errorf("yun139: failed to find the personal cloud host: %w", err)
	}
	for _, policy := range resp.Data.RoutePolicyList {
		if policy.ModName == "personal" && policy.HTTPSURL != "" {
			f.ep.cloudAPI = strings.TrimSuffix(policy.HTTPSURL, "/")
			fs.Debugf(f, "Personal cloud host is %s", f.ep.cloudAPI)
			return nil
		}
	}
	return errors.New("yun139: the route policy lists no personal cloud host: is this a personal cloud account?")
}

// ------------------------------------------------------------
// Fs methods

// Name of the remote (as passed into NewFs)
func (f *Fs) Name() string {
	return f.name
}

// Root of the remote (as passed into NewFs)
func (f *Fs) Root() string {
	return f.root
}

// String converts this Fs to a string
func (f *Fs) String() string {
	return fmt.Sprintf("Yun139 root '%s'", f.root)
}

// Precision return the precision of the Fs
func (f *Fs) Precision() time.Duration {
	// The service sets the times itself: they can't be uploaded
	return fs.ModTimeNotSupported
}

// Hashes returns the supported hash sets.
//
// The listings don't return any hash, so it is only known for a file
// which has just been uploaded in this run.
func (f *Fs) Hashes() hash.Set {
	return hash.Set(hash.SHA256)
}

// Features returns the optional features of this Fs
func (f *Fs) Features() *fs.Features {
	return f.features
}

// About gets quota information
func (f *Fs) About(ctx context.Context) (usage *fs.Usage, err error) {
	userDomainID := f.domainID()
	if userDomainID == "" {
		return nil, errors.New(`yun139: "rclone about" needs the user_domain_id: it is set by the user and password login, or copy the ud_id cookie of yun.139.com into the user_domain_id option`)
	}
	req := api.DiskQuotaRequest{UserDomainID: userDomainID}
	var resp api.DiskQuotaResponse
	err = f.callJSON(ctx, f.ep.userAPI+"/disk/quota/detail", true, &req, &resp)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to get the disk usage: %w", err)
	}
	const unit = 1024 * 1024 // the sizes are in MiB
	usage = &fs.Usage{
		Total: fs.NewUsageValue(resp.Data.DiskSize * unit),
		Free:  fs.NewUsageValue(resp.Data.FreeDiskSize * unit),
		Used:  fs.NewUsageValue((resp.Data.DiskSize - resp.Data.FreeDiskSize) * unit),
	}
	return usage, nil
}

// parseTime converts a timestamp of the API, returning the zero time
// if it can't be parsed
func parseTime(stamp string) time.Time {
	// The time zone offset is part of the stamp, so the result is
	// right wherever rclone runs
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		return time.Time{}
	}
	return t
}

// listAllFn is called by listAll for every entry of a directory
//
// It should return true to finish processing
type listAllFn func(*api.File) bool

// listAll lists the directory with the ID dirID, calling fn for every
// entry found.
//
// If fn ever returns true then it early exits with found = true
func (f *Fs) listAll(ctx context.Context, dirID string, fn listAllFn) (found bool, err error) {
	req := api.ListRequest{
		ImageThumbnailStyleList: []string{"Small", "Large"},
		OrderBy:                 "updated_at",
		OrderDirection:          "DESC",
		PageInfo:                api.PageInfo{PageSize: listPageSize},
		ParentFileID:            dirID,
	}
	for {
		var resp api.ListResponse
		err = f.callJSON(ctx, f.ep.cloudAPI+"/file/list", false, &req, &resp)
		if err != nil {
			return false, fmt.Errorf("yun139: couldn't list directory %q: %w", dirID, err)
		}
		for i := range resp.Data.Items {
			if fn(&resp.Data.Items[i]) {
				return true, nil
			}
		}
		cursor := resp.Data.NextPageCursor
		// Stop at the end of the listing, and if the service keeps
		// handing out the same cursor
		if cursor == "" || cursor == req.PageInfo.PageCursor {
			break
		}
		req.PageInfo.PageCursor = cursor
	}
	return false, nil
}

// FindLeaf finds a directory of name leaf in the folder with ID pathID
func (f *Fs) FindLeaf(ctx context.Context, pathID, leaf string) (pathIDOut string, found bool, err error) {
	// Find the leaf in pathID
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	found, err = f.listAll(ctx, pathID, func(item *api.File) bool {
		if item.Name == encodedLeaf && item.IsDir() {
			pathIDOut = item.FileID
			return true
		}
		return false
	})
	return pathIDOut, found, err
}

// CreateDir makes a directory with pathID as parent and name leaf
func (f *Fs) CreateDir(ctx context.Context, pathID, leaf string) (newID string, err error) {
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	if encodedLeaf == "" {
		return "", errors.New("yun139: folder name can't be empty")
	}
	req := api.CreateFolderRequest{
		ParentFileID:   pathID,
		Name:           encodedLeaf,
		Type:           api.TypeFolder,
		FileRenameMode: "force_rename",
	}
	var resp api.CreateResponse
	err = f.callJSON(ctx, f.ep.cloudAPI+"/file/create", false, &req, &resp)
	if err != nil {
		return "", fmt.Errorf("yun139: couldn't create folder %q: %w", leaf, err)
	}
	if resp.Data.FileID != "" {
		return resp.Data.FileID, nil
	}
	// The reply didn't say which folder was made, so look it up
	newID, found, err := f.FindLeaf(ctx, pathID, leaf)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("yun139: folder %q not found after creating it", leaf)
	}
	return newID, nil
}

// List the objects and directories in dir into entries.  The
// entries can be returned in any order but should be for a
// complete directory.
//
// dir should be "" to list the root, and should not have
// trailing slashes.
//
// This should return ErrDirNotFound if the directory isn't
// found.
func (f *Fs) List(ctx context.Context, dir string) (entries fs.DirEntries, err error) {
	directoryID, err := f.dirCache.FindDir(ctx, dir, false)
	if err != nil {
		return nil, err
	}
	var iErr error
	_, err = f.listAll(ctx, directoryID, func(info *api.File) bool {
		remote := path.Join(dir, f.opt.Enc.ToStandardName(info.Name))
		if info.IsDir() {
			// cache the directory ID for later lookups
			f.dirCache.Put(remote, info.FileID)
			entries = append(entries, fs.NewDir(remote, parseTime(info.UpdatedAt)).SetID(info.FileID))
			return false
		}
		o, err := f.newObjectWithInfo(ctx, remote, info)
		if err != nil {
			iErr = err
			return true
		}
		entries = append(entries, o)
		return false
	})
	if err != nil {
		return nil, err
	}
	if iErr != nil {
		return nil, iErr
	}
	return entries, nil
}

// Creates from the parameters passed in a half finished Object which
// must have setMetaData called on it
//
// Returns the object, leaf, directoryID and error.
//
// Used to create new objects
func (f *Fs) createObject(ctx context.Context, remote string) (o *Object, leaf string, directoryID string, err error) {
	// Create the directory for the object if it doesn't exist
	leaf, directoryID, err = f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return
	}
	// Temporary Object under construction
	o = &Object{
		fs:     f,
		remote: remote,
	}
	return o, leaf, directoryID, nil
}

// Return an Object from a path
//
// If it can't be found it returns the error fs.ErrorObjectNotFound.
func (f *Fs) newObjectWithInfo(ctx context.Context, remote string, info *api.File) (fs.Object, error) {
	o := &Object{
		fs:     f,
		remote: remote,
	}
	var err error
	if info != nil {
		// Set info
		err = o.setMetaData(info)
	} else {
		err = o.readMetaData(ctx) // reads info and meta, returning an error
	}
	if err != nil {
		return nil, err
	}
	return o, nil
}

// NewObject finds the Object at remote.  If it can't be found
// it returns the error fs.ErrorObjectNotFound.
func (f *Fs) NewObject(ctx context.Context, remote string) (fs.Object, error) {
	return f.newObjectWithInfo(ctx, remote, nil)
}

// Put the object into the container
//
// Copy the reader in to the new object which is returned.
//
// The new object may have been created if an error is returned
func (f *Fs) Put(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	existingObj, err := f.newObjectWithInfo(ctx, src.Remote(), nil)
	switch {
	case err == nil:
		return existingObj, existingObj.Update(ctx, in, src, options...)
	case errors.Is(err, fs.ErrorObjectNotFound):
		// Not found so create it
		return f.PutUnchecked(ctx, in, src, options...)
	default:
		return nil, err
	}
}

// PutStream uploads to the remote path with the modTime given of indeterminate size
func (f *Fs) PutStream(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	return f.Put(ctx, in, src, options...)
}

// PutUnchecked the object into the container
//
// This will produce a duplicate if the object already exists.
//
// Copy the reader in to the new object which is returned.
//
// The new object may have been created if an error is returned
func (f *Fs) PutUnchecked(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (fs.Object, error) {
	o, _, _, err := f.createObject(ctx, src.Remote())
	if err != nil {
		return nil, err
	}
	return o, o.Update(ctx, in, src, options...)
}

// Mkdir creates the container if it doesn't exist
func (f *Fs) Mkdir(ctx context.Context, dir string) error {
	_, err := f.dirCache.FindDir(ctx, dir, true)
	return err
}

// trash moves files or folders to the recycle bin
func (f *Fs) trash(ctx context.Context, ids []string) error {
	req := api.FileIDsRequest{FileIDs: ids}
	return f.callJSON(ctx, f.ep.cloudAPI+"/recyclebin/batchTrash", false, &req, nil)
}

// rename gives a file or folder a new name
func (f *Fs) rename(ctx context.Context, id, name string) error {
	req := api.UpdateFileRequest{FileID: id, Name: name}
	return f.callJSON(ctx, f.ep.cloudAPI+"/file/update", false, &req, nil)
}

// batchMove moves files or folders into another folder
func (f *Fs) batchMove(ctx context.Context, ids []string, dirID string) error {
	req := api.BatchRequest{FileIDs: ids, ToParentFileID: dirID}
	return f.callJSON(ctx, f.ep.cloudAPI+"/file/batchMove", false, &req, nil)
}

// batchCopy copies files into another folder, keeping their names
func (f *Fs) batchCopy(ctx context.Context, ids []string, dirID string) error {
	req := api.BatchRequest{FileIDs: ids, ToParentFileID: dirID}
	return f.callJSON(ctx, f.ep.cloudAPI+"/file/batchCopy", false, &req, nil)
}

// purgeCheck removes the root directory, if check is set then it
// refuses to do so if it has anything in
func (f *Fs) purgeCheck(ctx context.Context, dir string, check bool) error {
	root := path.Join(f.root, dir)
	if root == "" {
		return errors.New("can't purge root directory")
	}
	dc := f.dirCache
	rootID, err := dc.FindDir(ctx, dir, false)
	if err != nil {
		return err
	}

	if check {
		found, err := f.listAll(ctx, rootID, func(*api.File) bool {
			return true // return found
		})
		if err != nil {
			return err
		}
		if found {
			return fs.ErrorDirectoryNotEmpty
		}
	}

	// Trashing the folder takes everything in it along
	err = f.trash(ctx, []string{rootID})
	if err == nil {
		// Clear the directory cache after successful deletion
		dc.FlushDir(dir)
	}
	return err
}

// Rmdir deletes the root folder
//
// Returns an error if it isn't empty
func (f *Fs) Rmdir(ctx context.Context, dir string) error {
	return f.purgeCheck(ctx, dir, true)
}

// Purge deletes all the files in the directory
//
// Optional interface: Only implement this if you have a way of
// deleting all the files quicker than just running Remove() on the
// result of List()
func (f *Fs) Purge(ctx context.Context, dir string) error {
	return f.purgeCheck(ctx, dir, false)
}

// filesBefore returns the IDs of the files, but not the folders, in the
// folder with the ID dirID, and whether an entry of the folder, file or
// folder, is called name.
func (f *Fs) filesBefore(ctx context.Context, dirID, name string) (ids map[string]struct{}, taken bool, err error) {
	ids = make(map[string]struct{})
	_, err = f.listAll(ctx, dirID, func(item *api.File) bool {
		if !item.IsDir() {
			ids[item.FileID] = struct{}{}
		}
		if item.Name == name {
			taken = true
		}
		return false
	})
	return ids, taken, err
}

// findNewFile returns the entry of the copy which has just been made, in
// the folder with the ID dirID, of the file of size bytes called name,
// as sent to the API, or nil while the listing doesn't show the copy
// yet. The copy wasn't in the folder before, so isn't one of the files
// in known, and it goes by that name and is that size.
//
// The service may store the copy under another name, as it does with
// uploads, because the name is taken. When mayBeRenamed is set, which
// is when the name was taken, a new file of that size going by another
// name is taken for the copy if none shows up by name, the newest of
// them if there is more than one. It is only done then: when the name
// was free the copy has no reason to go by another name, and a new file
// of that size would be one which has nothing to do with the copy.
// Copies of that size into the folder take turns, see lockCopies, so
// that none of them is a file like that.
func (f *Fs) findNewFile(ctx context.Context, dirID, name string, size int64, known map[string]struct{}, mayBeRenamed bool) (file *api.File, err error) {
	var renamed *api.File // the newest of the new files of that size going by another name
	_, err = f.listAll(ctx, dirID, func(item *api.File) bool {
		if item.IsDir() || item.Size != size {
			return false
		}
		if _, wasThere := known[item.FileID]; wasThere {
			return false
		}
		if item.Name == name {
			file = item
			return true
		}
		if mayBeRenamed && (renamed == nil || parseTime(item.UpdatedAt).After(parseTime(renamed.UpdatedAt))) {
			renamed = item
		}
		return false
	})
	if err == nil && file == nil {
		file = renamed
	}
	return file, err
}

// copyKey names the copies which take turns: those of files of one size
// into one folder
type copyKey struct {
	dirID string
	size  int64
}

// lockCopies makes the caller the only one copying files of size bytes
// into the folder with the ID dirID until the function it returns is
// called. A copy is told from the other files of its folder by its name
// and size and by what the folder held before it was made. Copies made
// at the same time would be in each other's way there: while a listing
// lags behind, the copy of one could pass for a copy the other is
// looking for, stored under another name. So they take turns, and the
// folder is as the last copy left it when it is looked at.
func (f *Fs) lockCopies(dirID string, size int64) (unlock func()) {
	key := copyKey{dirID: dirID, size: size}
	f.copyMu.Lock()
	if f.copyLocks == nil {
		f.copyLocks = make(map[copyKey]*sync.Mutex)
	}
	lock := f.copyLocks[key]
	if lock == nil {
		lock = &sync.Mutex{}
		f.copyLocks[key] = lock
	}
	f.copyMu.Unlock()
	lock.Lock()
	return lock.Unlock
}

// fileByID returns the entry with the ID id in the directory with the
// ID dirID, or nil if the listing doesn't have it
func (f *Fs) fileByID(ctx context.Context, dirID, id string) (file *api.File, err error) {
	_, err = f.listAll(ctx, dirID, func(item *api.File) bool {
		if item.FileID == id {
			file = item
			return true
		}
		return false
	})
	return file, err
}

// findFileID returns the ID of the file called name, as sent to the
// API, in the directory with the ID dirID, or "" if there is none.
// Files whose IDs are in exclude are ignored.
func (f *Fs) findFileID(ctx context.Context, dirID, name string, exclude ...string) (id string, err error) {
	_, err = f.listAll(ctx, dirID, func(item *api.File) bool {
		if item.Name == name && !item.IsDir() && !slices.Contains(exclude, item.FileID) {
			id = item.FileID
			return true
		}
		return false
	})
	return id, err
}

// replaceFile gives the file newID, which is in the folder with the
// ID dirID, the name leaf in place of the file oldID, if there is one.
// renameNew is set when the new file doesn't go by leaf yet.
//
// The old file is renamed out of the way rather than deleted straight
// away, as the service may keep treating a name as taken for a while
// after the file which had it was deleted, and it is only put in the
// recycle bin once the new file is in place. If putting the new file
// in place fails, the old file gets its name back.
//
// oldIntact is true when the old file is still there under its name,
// because nothing was done to it or because a failure undid what had
// been. The new file is left alone then: it is up to the caller what
// to do with it.
func (f *Fs) replaceFile(ctx context.Context, dirID, oldID, newID, leaf string, renameNew bool) (oldIntact bool, err error) {
	if oldID == "" {
		if renameNew {
			return true, f.rename(ctx, newID, leaf)
		}
		return true, nil
	}
	aside, err := uniqueName(leaf)
	if err != nil {
		return true, err
	}
	err = f.rename(ctx, oldID, aside)
	if err != nil {
		return true, fmt.Errorf("yun139: failed to rename the old %q out of the way: %w", leaf, err)
	}
	if renameNew {
		err = f.rename(ctx, newID, leaf)
		if err != nil {
			// Give the old file its name back
			if backErr := f.rename(ctx, oldID, leaf); backErr != nil {
				return false, fmt.Errorf("yun139: failed to rename the new file to %q (%v) and to give the old one its name back: the old file is left as %q: %w", leaf, err, aside, backErr)
			}
			return true, fmt.Errorf("yun139: failed to rename the new file to %q: %w", leaf, err)
		}
	}
	// The new file is in place, so the old one isn't needed any more
	err = f.trash(ctx, []string{oldID})
	if err != nil {
		// The names are as they should be: say where the old file is left
		fs.Errorf(f, "yun139: failed to delete the replaced %q: it is left as %q: %v", leaf, aside, err)
	}
	return false, nil
}

// Copy src to this remote using server-side copy operations.
//
// This is stored with the remote path given.
//
// It returns the destination Object and a possible error.
//
// Will only be called if src.Fs().Name() == f.Name().
//
// If it isn't possible then return fs.ErrorCantCopy
//
// The copy is made before anything happens to the file which is at
// remote already: if the copy fails, that file is as it was. The copy
// is made under the name of the source, and the service may store it
// under another name when that name is taken in the folder, as it does
// with uploads: the copy is found by its size then. Should the service
// refuse the copy instead, the copy fails.
func (f *Fs) Copy(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		fs.Debugf(src, "Can't copy - not same remote type")
		return nil, fs.ErrorCantCopy
	}
	err := srcObj.readMetaData(ctx)
	if err != nil {
		return nil, err
	}
	srcPath := srcObj.fs.rootSlash() + srcObj.remote
	dstPath := f.rootSlash() + remote
	if srcPath == dstPath {
		return nil, fmt.Errorf("can't copy %q -> %q as they are same name", srcPath, dstPath)
	}

	// Find the source and the destination directories
	srcLeaf, _, err := srcObj.fs.dirCache.FindPath(ctx, srcObj.remote, false)
	if err != nil {
		return nil, err
	}
	srcLeaf = f.opt.Enc.FromStandardName(srcLeaf)
	dstLeaf, dstDirectoryID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return nil, err
	}
	dstLeaf = f.opt.Enc.FromStandardName(dstLeaf)

	// Copies of files of one size into this folder take turns, see
	// lockCopies
	unlock := f.lockCopies(dstDirectoryID, srcObj.size)
	defer unlock()

	// The copy goes by the name of the source: to tell it apart from
	// the other files in the folder, they have to be known before it is
	// made. So does whether that name is taken, as the service may
	// store the copy under another name then.
	before, taken, err := f.filesBefore(ctx, dstDirectoryID, srcLeaf)
	if err != nil {
		return nil, err
	}

	err = f.batchCopy(ctx, []string{srcObj.id}, dstDirectoryID)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to copy %q: %w", srcObj.remote, err)
	}
	var copied *api.File // the copy, once the listing shows it
	err = waitUntil(ctx, writeLagRetries, writeLagDelay, func() (bool, error) {
		var err error
		copied, err = f.findNewFile(ctx, dstDirectoryID, srcLeaf, srcObj.size, before, taken)
		if err != nil {
			return false, fmt.Errorf("yun139: couldn't look for the copy of %q: %w", srcObj.remote, err)
		}
		return copied != nil, nil
	})
	if err != nil {
		return nil, err
	}
	if copied == nil {
		return nil, fmt.Errorf("yun139: copy of %q didn't show up in %q: the service may have stored it under another name", srcObj.remote, path.Dir(remote))
	}
	newID := copied.FileID

	// The file the copy is going to replace is looked up now: it may
	// well have the same name as the copy by now
	oldID, err := f.findFileID(ctx, dstDirectoryID, dstLeaf, newID)
	if err != nil {
		// Nothing has been done to the old file, so the copy is one
		// too many
		f.discardCopy(ctx, newID, srcObj.remote, remote)
		return nil, err
	}
	oldIntact, err := f.replaceFile(ctx, dstDirectoryID, oldID, newID, dstLeaf, copied.Name != dstLeaf)
	if err != nil {
		if oldIntact {
			f.discardCopy(ctx, newID, srcObj.remote, remote)
		}
		return nil, fmt.Errorf("yun139: failed to copy %q to %q: %w", srcObj.remote, remote, err)
	}

	return &Object{
		fs:          f,
		remote:      remote,
		hasMetaData: true,
		size:        srcObj.size,
		modTime:     time.Now(),
		id:          newID,
		sha256:      srcObj.sha256,
	}, nil
}

// discardCopy puts a copy of srcRemote which was made for remote but is
// not going to be used back in the recycle bin. It is called when
// nothing took the place of the file which was at remote already, so
// the copy is one too many; a failure to remove it is logged, as the
// caller is reporting one already.
func (f *Fs) discardCopy(ctx context.Context, id, srcRemote, remote string) {
	if err := f.trash(ctx, []string{id}); err != nil {
		fs.Errorf(f, "yun139: failed to remove the copy of %q: it is left in %q: %v", srcRemote, path.Dir(remote), err)
	}
}

// waitUntil calls look until it returns true, up to attempts times in
// all, waiting for delay in between
func waitUntil(ctx context.Context, attempts int, delay time.Duration, look func() (bool, error)) (err error) {
	for attempt := 1; ; attempt++ {
		ok, err := look()
		if err != nil {
			return err
		}
		if ok || attempt >= attempts {
			return nil
		}
		fs.Debugf(nil, "Not there yet, looking again in %v", delay)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

// moveBack undoes a move of the file with the ID id which went wrong
// after the file had arrived in another folder: it is moved back to the
// folder it came from and gets the name leaf back which it had before
// it left.
func (f *Fs) moveBack(ctx context.Context, id, srcDirectoryID, srcLeaf string) error {
	if err := f.batchMove(ctx, []string{id}, srcDirectoryID); err != nil {
		return fmt.Errorf("failed to move it back to its folder: %w", err)
	}
	if err := f.rename(ctx, id, srcLeaf); err != nil {
		return fmt.Errorf("failed to give it back its name %q: it is left with its temporary name: %w", srcLeaf, err)
	}
	return nil
}

// Move src to this remote using server-side move operations.
//
// This is stored with the remote path given.
//
// It returns the destination Object and a possible error.
//
// Will only be called if src.Fs().Name() == f.Name().
//
// If it isn't possible then return fs.ErrorCantMove
//
// The file which is at remote already, if there is one, is left alone
// until the source is ready to take its name, and is only put in the
// recycle bin once the source has it. A source which changes folder
// travels under a temporary name to get there. Should putting the
// source in place fail, it is moved back to where it came from, so
// that either the old file or the source is under the right name
// whatever goes wrong.
func (f *Fs) Move(ctx context.Context, src fs.Object, remote string) (fs.Object, error) {
	srcObj, ok := src.(*Object)
	if !ok {
		fs.Debugf(src, "Can't move - not same remote type")
		return nil, fs.ErrorCantMove
	}
	err := srcObj.readMetaData(ctx)
	if err != nil {
		return nil, err
	}
	srcPath := srcObj.fs.rootSlash() + srcObj.remote
	dstPath := f.rootSlash() + remote
	if srcPath == dstPath {
		// Nothing to do
		return srcObj, nil
	}

	// Find the source and the destination directories and leaf names
	srcLeaf, srcDirectoryID, err := srcObj.fs.dirCache.FindPath(ctx, srcObj.remote, false)
	if err != nil {
		return nil, err
	}
	srcLeaf = f.opt.Enc.FromStandardName(srcLeaf)
	dstLeaf, dstDirectoryID, err := f.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return nil, err
	}
	dstLeaf = f.opt.Enc.FromStandardName(dstLeaf)

	id := srcObj.id
	failed := func(err error) error {
		return fmt.Errorf("yun139: failed to move %q to %q: %w", srcObj.remote, remote, err)
	}

	if srcDirectoryID == dstDirectoryID {
		// A rename, over the file which has the name already, if there is one
		oldID, err := f.findFileID(ctx, dstDirectoryID, dstLeaf, id)
		if err != nil {
			// Nothing was done yet
			return nil, failed(err)
		}
		_, err = f.replaceFile(ctx, dstDirectoryID, oldID, id, dstLeaf, true)
		if err != nil {
			return nil, failed(err)
		}
	} else {
		// The source travels under a name of its own: so the service
		// is never asked for two files of one name in a folder, and
		// the file which is at the destination already, if there is
		// one, keeps its name until the source is ready to take it
		var travelName string
		travelName, err = uniqueName(srcLeaf)
		if err == nil {
			err = f.rename(ctx, id, travelName)
		}
		if err != nil {
			// The source is as it was
			return nil, failed(err)
		}
		err = f.batchMove(ctx, []string{id}, dstDirectoryID)
		if err != nil {
			// The source didn't go anywhere: give it its name back
			if backErr := f.rename(ctx, id, srcLeaf); backErr != nil {
				return nil, fmt.Errorf("yun139: failed to move %q to %q (%v) and to give the source its name back: it is left as %q: %w", srcObj.remote, remote, err, travelName, backErr)
			}
			return nil, failed(err)
		}
		// stranded reports cause, which struck once the source had left
		// its folder but before anything was done to the file at the
		// destination: the source is put back where it came from first,
		// unless that fails too
		stranded := func(cause error) error {
			if backErr := f.moveBack(ctx, id, srcDirectoryID, srcLeaf); backErr != nil {
				return fmt.Errorf("yun139: failed to move %q to %q (%v) and to move the source back: it is left in %q: %w", srcObj.remote, remote, cause, path.Dir(remote), backErr)
			}
			return failed(cause)
		}

		// The file at the destination, if there is one, has the name
		// the source is going to have all to itself, as the source
		// travels under a name of its own. It is looked up now.
		oldID, err := f.findFileID(ctx, dstDirectoryID, dstLeaf, id)
		if err != nil {
			return nil, stranded(err)
		}
		oldIntact, err := f.replaceFile(ctx, dstDirectoryID, oldID, id, dstLeaf, true)
		if err != nil {
			if oldIntact {
				// Nothing took the place of the file at the destination,
				// so the source goes back where it came from
				return nil, stranded(err)
			}
			return nil, failed(err)
		}
	}

	// The directory cache of the source no longer holds the file
	srcObj.fs.dirCache.FlushDir(srcObj.remote)
	if srcObj.fs != f {
		f.dirCache.FlushDir(remote)
	}

	return &Object{
		fs:          f,
		remote:      remote,
		hasMetaData: true,
		size:        srcObj.size,
		modTime:     srcObj.modTime,
		id:          id,
		sha256:      srcObj.sha256,
	}, nil
}

// uniqueName returns name with a random ending which no other file is
// likely to have. Names which are long already are shortened to leave
// room for the ending.
func uniqueName(name string) (string, error) {
	suffix, err := randomString(8)
	if err != nil {
		return "", err
	}
	const keep = 200 // bytes of the name to keep, leaving room for the ending
	if len(name) > keep {
		cut := keep
		for cut > 0 && !utf8.RuneStart(name[cut]) {
			cut--
		}
		name = name[:cut]
	}
	return name + "." + suffix + ".rclonetmp", nil
}

// DirMove moves src, srcRemote to this remote at dstRemote
// using server-side move operations.
//
// Will only be called if src.Fs().Name() == f.Name()
//
// If it isn't possible then return fs.ErrorCantDirMove
//
// If destination exists then return fs.ErrorDirExists
func (f *Fs) DirMove(ctx context.Context, src fs.Fs, srcRemote, dstRemote string) error {
	srcFs, ok := src.(*Fs)
	if !ok {
		fs.Debugf(src, "Can't move directory - not same remote type")
		return fs.ErrorCantDirMove
	}

	srcID, srcDirectoryID, srcLeaf, dstDirectoryID, dstLeaf, err := f.dirCache.DirMove(ctx, srcFs.dirCache, srcFs.root, srcRemote, f.root, dstRemote)
	if err != nil {
		return err
	}
	srcLeaf = f.opt.Enc.FromStandardName(srcLeaf)
	dstLeaf = f.opt.Enc.FromStandardName(dstLeaf)

	if dstLeaf != srcLeaf {
		err = f.rename(ctx, srcID, dstLeaf)
		if err != nil {
			return fmt.Errorf("yun139: failed to rename directory %q to %q: %w", srcRemote, dstRemote, err)
		}
	}
	if dstDirectoryID != srcDirectoryID {
		err = f.batchMove(ctx, []string{srcID}, dstDirectoryID)
		if err != nil {
			return fmt.Errorf("yun139: failed to move directory %q to %q: %w", srcRemote, dstRemote, err)
		}
	}

	// Clear the directory cache for both source and destination
	srcFs.dirCache.FlushDir(srcRemote)
	if srcFs != f {
		f.dirCache.FlushDir(dstRemote)
	}
	return nil
}

// rootSlash returns root with a trailing slash
func (f *Fs) rootSlash() string {
	if f.root == "" {
		return f.root
	}
	return f.root + "/"
}

// DirCacheFlush resets the directory cache - used in testing as an optional interface
func (f *Fs) DirCacheFlush() {
	f.dirCache.ResetRoot()
}

// ------------------------------------------------------------
// Object methods

// Fs returns the parent Fs
func (o *Object) Fs() fs.Info {
	return o.fs
}

// Return a string version
func (o *Object) String() string {
	if o == nil {
		return "<nil>"
	}
	return o.remote
}

// Remote returns the remote path
func (o *Object) Remote() string {
	return o.remote
}

// ID returns the ID of the object if known, or "" if not
func (o *Object) ID() string {
	return o.id
}

// Hash returns the SHA-256 of the object if it is known, or ""
func (o *Object) Hash(ctx context.Context, t hash.Type) (string, error) {
	if t != hash.SHA256 {
		return "", hash.ErrUnsupported
	}
	if o.sha256 == "" && o.hasMetaData && o.size == 0 {
		// An empty file has a well known hash
		return emptySHA256, nil
	}
	return o.sha256, nil
}

// Size returns the size of an object in bytes
func (o *Object) Size() int64 {
	if o.hasMetaData {
		return o.size
	}
	err := o.readMetaData(context.TODO())
	if err != nil {
		fs.Logf(o, "Failed to read metadata: %v", err)
		return 0
	}
	return o.size
}

// setMetaData sets the metadata from info
func (o *Object) setMetaData(info *api.File) (err error) {
	if info.IsDir() {
		return fs.ErrorIsDir
	}
	o.hasMetaData = true
	o.size = info.Size
	o.modTime = parseTime(info.UpdatedAt)
	o.id = info.FileID
	o.sha256 = ""
	return nil
}

// readMetaData gets the metadata if it hasn't already been fetched
//
// it also sets the info
func (o *Object) readMetaData(ctx context.Context) (err error) {
	if o.hasMetaData {
		return nil
	}
	info, err := o.fs.readMetaDataForPath(ctx, o.remote)
	if err != nil {
		return err
	}
	return o.setMetaData(info)
}

// readMetaDataForPath reads the metadata from the path
func (f *Fs) readMetaDataForPath(ctx context.Context, path string) (info *api.File, err error) {
	leaf, directoryID, err := f.dirCache.FindPath(ctx, path, false)
	if err != nil {
		if errors.Is(err, fs.ErrorDirNotFound) {
			return nil, fs.ErrorObjectNotFound
		}
		return nil, err
	}
	encodedLeaf := f.opt.Enc.FromStandardName(leaf)
	isDir := false
	found, err := f.listAll(ctx, directoryID, func(item *api.File) bool {
		if item.Name != encodedLeaf {
			return false
		}
		if item.IsDir() {
			// Keep looking in case there is also a file of that name
			isDir = true
			return false
		}
		info = item
		return true
	})
	if err != nil {
		return nil, err
	}
	if !found {
		if isDir {
			return nil, fs.ErrorIsDir
		}
		return nil, fs.ErrorObjectNotFound
	}
	return info, nil
}

// ModTime returns the modification time of the object
//
// It attempts to read the objects mtime and if that isn't present the
// LastModified returned in the http headers
func (o *Object) ModTime(ctx context.Context) time.Time {
	err := o.readMetaData(ctx)
	if err != nil {
		fs.Logf(o, "Failed to read metadata: %v", err)
		return time.Now()
	}
	return o.modTime
}

// SetModTime sets the modification time of the object
//
// The service doesn't let it be set, so this always returns
// ErrorCantSetModTime.
func (o *Object) SetModTime(ctx context.Context, modTime time.Time) error {
	return fs.ErrorCantSetModTime
}

// Storable returns a boolean showing whether this object storable
func (o *Object) Storable() bool {
	return true
}

// getDownloadURL asks the service for a URL the file can be
// downloaded from
func (f *Fs) getDownloadURL(ctx context.Context, id string) (string, error) {
	req := api.GetDownloadURLRequest{FileID: id}
	var resp api.GetDownloadURLResponse
	err := f.callJSON(ctx, f.ep.cloudAPI+"/file/getDownloadUrl", false, &req, &resp)
	if err != nil {
		return "", fmt.Errorf("yun139: failed to get the download URL: %w", err)
	}
	if resp.Data.CDNSwitch && resp.Data.CDNURL != "" {
		return resp.Data.CDNURL, nil
	}
	if resp.Data.URL == "" {
		return "", errors.New("yun139: got no download URL")
	}
	return resp.Data.URL, nil
}

// Open an object for read
func (o *Object) Open(ctx context.Context, options ...fs.OpenOption) (in io.ReadCloser, err error) {
	if o.id == "" {
		return nil, errors.New("can't download - no id")
	}
	if o.hasMetaData && o.size == 0 {
		return io.NopCloser(strings.NewReader("")), nil
	}
	fs.FixRangeOption(options, o.size)
	downloadURL := ""
	refreshed := false
	var resp *http.Response
	err = o.fs.pacer.Call(func() (bool, error) {
		if downloadURL == "" {
			var urlErr error
			downloadURL, urlErr = o.fs.getDownloadURL(ctx, o.id)
			if urlErr != nil {
				return false, urlErr
			}
		}
		opts := rest.Opts{
			Method:  "GET",
			RootURL: downloadURL,
			Options: options,
		}
		var callErr error
		resp, callErr = o.fs.srv.Call(ctx, &opts)
		// The download URLs are only valid for a while: ask for a new
		// one if the one we have is refused
		if !refreshed && resp != nil && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
			refreshed = true
			downloadURL = ""
			return true, callErr
		}
		return o.fs.shouldRetry(ctx, resp, callErr)
	})
	if err != nil {
		return nil, fmt.Errorf("failed to open file %q for reading: %w", o.remote, err)
	}
	// A range which was asked for has to have been honoured: reading
	// the whole file in its place would go unnoticed otherwise
	err = rest.CheckContentRange(resp, options, o.size)
	if err != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("failed to open file %q for reading: %w", o.remote, err)
	}
	return resp.Body, nil
}

// Remove an object
func (o *Object) Remove(ctx context.Context) error {
	return o.fs.trash(ctx, []string{o.id})
}

// Check the interfaces are satisfied
var (
	_ fs.Fs              = (*Fs)(nil)
	_ fs.Purger          = (*Fs)(nil)
	_ fs.Copier          = (*Fs)(nil)
	_ fs.Mover           = (*Fs)(nil)
	_ fs.DirMover        = (*Fs)(nil)
	_ fs.Abouter         = (*Fs)(nil)
	_ fs.OpenChunkWriter = (*Fs)(nil)
	_ fs.DirCacheFlusher = (*Fs)(nil)
	_ dircache.DirCacher = (*Fs)(nil)
	_ fs.Object          = (*Object)(nil)
	_ fs.IDer            = (*Object)(nil)
)

package yun139

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/lib/random"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ------------------------------------------------------------
// Helpers

// testContext returns a context which doesn't retry for long
func testContext(t *testing.T) context.Context {
	ctx, ci := fs.AddConfig(context.Background())
	ci.LowLevelRetries = 3
	return ctx
}

// fstestTime is the modification time of the test files
func fstestTime() time.Time {
	return time.Date(2001, 2, 3, 4, 5, 6, 499999999, time.UTC)
}

// configmapSimple turns a map into a config
func configmapSimple(m map[string]string) configmap.Simple {
	config := configmap.Simple{}
	for key, value := range m {
		config.Set(key, value)
	}
	return config
}

// testAuthorization makes credentials whose token expires at expiry
func testAuthorization(account string, expiry time.Time) authorization {
	return authorization{
		clientType: "pc",
		account:    account,
		token:      "part1|part2|part3|" + fmt.Sprint(expiry.UnixMilli()),
		expiry:     expiry,
	}
}

// sourceInfo is the ObjectInfo of a file being uploaded in the tests
func sourceInfo(remote string, contents string, hashes map[hash.Type]string) fs.ObjectInfo {
	return object.NewStaticObjectInfo(remote, fstestTime(), int64(len(contents)), false, hashes, nil)
}

// sha256Of returns the SHA-256 of a string as the backend writes it
func sha256Of(contents string) string {
	sum, err := sha256Hex(strings.NewReader(contents))
	if err != nil {
		panic(err)
	}
	return sum
}

// ------------------------------------------------------------
// The fake service

// recordedCall is a request the fake service received
type recordedCall struct {
	method string
	path   string
	query  url.Values
	header http.Header
	body   []byte
}

// fakeUpload is a stream upload the fake service has started
type fakeUpload struct {
	id     string
	fileID string
	name   string
	dirID  string
	size   int64
	hash   string // content hash the upload was created with
	parts  map[int][]byte
}

// fakeService stands in for the Yun139 and 139 Mail services
type fakeService struct {
	t   *testing.T
	srv *httptest.Server
	mu  sync.Mutex
	// calls is every request the service received
	calls []recordedCall

	dirs      map[string][]*api.File // folder ID → entries
	contents  map[string][]byte      // file ID → content
	uploads   map[string]*fakeUpload
	nextID    int
	session   int       // 139 Mail sessions started
	lastAdded *api.File // the entry which was made last

	// The knobs of the test
	tokens           map[string]bool // Basic credentials, without the prefix, which the API accepts
	authRejects      int             // API calls to refuse with HTTP 401 before accepting the token
	pageSize         int             // entries per page of a listing, 0 for all of them
	stuckCursor      bool            // keep handing out the same cursor
	failLists        int             // listings to fail
	rapidUpload      bool            // the create upload makes the file from the hash alone
	exist            bool            // the create upload reports the file exists already
	expiredParts     map[int]bool    // part numbers whose upload URL has run out
	putFailures      int             // part uploads to fail with HTTP 500
	completeFailures int             // uploads whose completion is refused
	copyFailures     int             // server side copies to refuse
	moveFailures     int             // server side moves to refuse
	trashFailures    int             // files which can't be put in the recycle bin yet
	renameFailures   map[string]int  // files whose rename is refused, by ID
	nameFailures     map[string]int  // names a file can't be renamed to (yet)
	folderID         bool            // say which ID a folder got when it is made
	downloadRefusals int             // downloads to refuse with HTTP 403
	ignoreRange      bool            // send the whole file whatever was asked for
	riskCode         string          // risk control code the mail login answers with
	smsCode          string          // SMS code the mail service accepts
	refreshToken     string          // token the refresh endpoint hands out, "" to refuse it
	badArtifact      bool            // the third party login refuses the artifact
	refuseSID        string          // the session whose artifact can't be had any more
	listingLag       int             // listings which don't show the entry made last
	noDuplicates     bool            // refuse a second file of a name in a folder
	autoRenameCopies bool            // a copy whose name is taken arrives under another name
}

// the account the fake services know
const (
	testAccount = "13800000000"
	testPass    = "s3cret-pass"
)

// newFakeService starts the fake service
func newFakeService(t *testing.T) *fakeService {
	s := &fakeService{
		t:              t,
		dirs:           map[string][]*api.File{rootID: nil},
		contents:       map[string][]byte{},
		uploads:        map[string]*fakeUpload{},
		tokens:         map[string]bool{},
		expiredParts:   map[int]bool{},
		renameFailures: map[string]int{},
		nameFailures:   map[string]int{},
	}
	s.srv = httptest.NewServer(s)
	t.Cleanup(s.srv.Close)
	return s
}

// newFs makes an Fs which talks to the fake service, authorised with a
// token which is valid for a long time
func (s *fakeService) newFs(t *testing.T, opt *Options) (*Fs, configmap.Simple) {
	if opt == nil {
		opt = &Options{ClientType: clientTypeWeb, UploadConcurrency: 1, RapidUpload: true, Enc: defaultEncoding}
	}
	m := configmap.Simple{"type": "yun139"}
	f, err := newAuthClient(testContext(t), "TestYun139", "", m, opt)
	require.NoError(t, err)
	s.pointAt(f)
	s.loginAs(f, testAccount, time.Now().Add(365*24*time.Hour))
	return f, m
}

// newLoginFs makes an Fs which has to log in with the user and pass
// it is configured with, as a remote without a saved authorization does
func (s *fakeService) newLoginFs(t *testing.T) (f *Fs, m configmap.Simple) {
	pass := obscure.MustObscure(testPass)
	m = configmap.Simple{"type": "yun139", "user": testAccount, "pass": pass}
	opt := &Options{User: testAccount, Pass: pass, ClientType: clientTypeWeb, UploadConcurrency: 1, RapidUpload: true, Enc: defaultEncoding}
	f, err := newAuthClient(testContext(t), "TestYun139", "", m, opt)
	require.NoError(t, err)
	s.pointAt(f)
	return f, m
}

// pointAt makes f use the fake service
func (s *fakeService) pointAt(f *Fs) {
	f.ep.userAPI = s.srv.URL + "/user"
	f.ep.cloudAPI = s.srv.URL + "/cloud"
	f.ep.tokenRefresh = s.srv.URL + "/tellin/authTokenRefresh.do"
	f.ep.mailLogin = s.srv.URL + "/Login/Login.ashx"
	f.ep.mailSMS = s.srv.URL + "/mail/s"
	f.ep.mailArtifact = s.srv.URL + "/mail/setting/s"
}

// basicCredentials is what the backend sends after "Basic ": the
// client type, the account and the token, base64 encoded
func basicCredentials(clientType, account, token string) string {
	return base64.StdEncoding.EncodeToString([]byte(clientType + ":" + account + ":" + token))
}

// loginAs installs a token which the fake service accepts
func (s *fakeService) loginAs(f *Fs, account string, expiry time.Time) string {
	auth := testAuthorization(account, expiry)
	s.acceptToken(auth.clientType, account, auth.token)
	f.setAuthorization(auth, "udid-"+account)
	return auth.encode()
}

// acceptToken makes the fake service accept a token
func (s *fakeService) acceptToken(clientType, account, token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens[basicCredentials(clientType, account, token)] = true
}

// forgetTokens makes the fake service refuse every token
func (s *fakeService) forgetTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = map[string]bool{}
}

// callsTo returns the requests sent to a path
func (s *fakeService) callsTo(path string) []recordedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var calls []recordedCall
	for _, call := range s.calls {
		if call.path == path {
			calls = append(calls, call)
		}
	}
	return calls
}

// addFile puts a file into a folder of the fake service
func (s *fakeService) addFile(dirID, name string, contents []byte) *api.File {
	s.mu.Lock()
	defer s.mu.Unlock()
	file := s.newFileLocked(name, contents)
	s.dirs[dirID] = append(s.dirs[dirID], file)
	return file
}

// newFileLocked makes a file entry with an ID of its own; call with mu held
func (s *fakeService) newFileLocked(name string, contents []byte) *api.File {
	s.nextID++
	return s.newEntryLocked(fmt.Sprintf("file%d", s.nextID), name, contents, false)
}

// newEntryLocked makes an entry with the given ID, which is the entry
// made last; call with mu held
func (s *fakeService) newEntryLocked(id, name string, contents []byte, isDir bool) *api.File {
	file := &api.File{
		FileID:    id,
		Name:      name,
		Size:      int64(len(contents)),
		Type:      api.TypeFile,
		CreatedAt: "2024-05-06T07:08:09.000+08:00",
		UpdatedAt: "2024-05-06T07:08:09.123+08:00",
	}
	if isDir {
		file.Type = api.TypeFolder
		file.Size = 0
	}
	s.contents[file.FileID] = contents
	s.lastAdded = file
	return file
}

// newSession starts a 139 Mail session, setting its cookies
func (s *fakeService) newSession(w http.ResponseWriter) string {
	s.mu.Lock()
	s.session++
	n := s.session
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "RMKEY", Value: fmt.Sprintf("rm-%d", n), Path: "/"})
	http.SetCookie(w, &http.Cookie{Name: "Os_SSo_Sid", Value: fmt.Sprintf("SID-%d", n), Path: "/"})
	http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: fmt.Sprintf("session-%d", n), Path: "/"})
	return fmt.Sprintf("SID-%d", n)
}

// addFolder puts a folder into a folder of the fake service
func (s *fakeService) addFolder(dirID, name string) *api.File {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	folder := s.newEntryLocked(fmt.Sprintf("folder%d", s.nextID), name, nil, true)
	s.dirs[dirID] = append(s.dirs[dirID], folder)
	s.dirs[folder.FileID] = nil
	return folder
}

// findFileLocked returns the entry with the ID and the folder it is in;
// call with mu held
func (s *fakeService) findFileLocked(id string) (*api.File, string) {
	for dirID, files := range s.dirs {
		for _, file := range files {
			if file.FileID == id {
				return file, dirID
			}
		}
	}
	return nil, ""
}

// fileNamedLocked returns the file called name in a folder; call with mu held
func (s *fakeService) fileNamedLocked(dirID, name string) *api.File {
	for _, file := range s.dirs[dirID] {
		if file.Name == name && !file.IsDir() {
			return file
		}
	}
	return nil
}

// removeFileLocked takes an entry out of its folder; call with mu held
func (s *fakeService) removeFileLocked(id string) bool {
	for dirID, files := range s.dirs {
		for i, file := range files {
			if file.FileID == id {
				s.dirs[dirID] = append(files[:i], files[i+1:]...)
				return true
			}
		}
	}
	return false
}

// json writes a reply of the API
func (s *fakeService) json(w http.ResponseWriter, status int, reply any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	encode := json.NewEncoder(w)
	encode.SetEscapeHTML(false)
	_ = encode.Encode(reply)
}

// ServeHTTP routes a request of the backend
func (s *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	require.NoError(s.t, err)
	s.mu.Lock()
	s.calls = append(s.calls, recordedCall{r.Method, r.URL.Path, r.URL.Query(), r.Header.Clone(), body})
	s.mu.Unlock()

	switch {
	case r.URL.Path == "/user/thirdlogin":
		s.serveThirdLogin(w, r, body)
	case strings.HasPrefix(r.URL.Path, "/cloud/") || strings.HasPrefix(r.URL.Path, "/user/"):
		s.serveAPI(w, r, body)
	case r.URL.Path == "/tellin/authTokenRefresh.do":
		s.serveTokenRefresh(w, r, body)
	case strings.HasPrefix(r.URL.Path, "/part/"):
		s.servePart(w, r, body)
	case strings.HasPrefix(r.URL.Path, "/download/"):
		s.serveDownload(w, r)
	case r.URL.Path == "/Login/Login.ashx":
		s.serveMailLogin(w, r, body)
	case strings.HasPrefix(r.URL.Path, "/mail/"):
		s.serveMail(w, r, body)
	default:
		http.NotFound(w, r)
	}
}

// serveAPI handles the JSON endpoints: it checks the authorization
// and that the signature matches the body which was sent
func (s *fakeService) serveAPI(w http.ResponseWriter, r *http.Request, body []byte) {
	auth := strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
	s.mu.Lock()
	reject := s.authRejects > 0
	if reject {
		s.authRejects--
	}
	known := s.tokens[auth]
	s.mu.Unlock()
	switch {
	case auth == "" || reject:
		s.json(w, http.StatusUnauthorized, api.Response{Code: "401", Message: "not authorized"})
		return
	case !known:
		s.json(w, http.StatusOK, api.Response{Code: "19001", Message: "登录失效，请重新登录"})
		return
	}
	sign := strings.Split(r.Header.Get("Mcloud-Sign"), ",")
	if len(sign) != 3 || sign[0] == "" || sign[1] == "" || calSign(string(body), sign[0], sign[1]) != sign[2] {
		s.json(w, http.StatusBadRequest, api.Response{Code: "sign", Message: "bad signature for body " + string(body)})
		return
	}
	switch r.URL.Path {
	case "/user/route/qryRoutePolicy":
		var req api.RoutePolicyRequest
		require.NoError(s.t, json.Unmarshal(body, &req))
		if req.UserInfo.AccountName == "" || req.UserInfo.AccountType != 1 || req.UserInfo.UserType != 1 || req.ModAddrType != 1 {
			s.json(w, http.StatusOK, api.Response{Code: "param", Message: "bad route policy request"})
			return
		}
		s.json(w, http.StatusOK, map[string]any{
			"success": true, "code": "0", "message": "success",
			"data": map[string]any{"routePolicyList": []map[string]string{
				{"siteID": "1", "modName": "family", "httpUrl": "http://family", "httpsUrl": s.srv.URL + "/family"},
				{"siteID": "2", "modName": "personal", "httpUrl": "http://personal", "httpsUrl": s.srv.URL + "/cloud"},
			}},
		})
	case "/user/disk/quota/detail":
		var req api.DiskQuotaRequest
		require.NoError(s.t, json.Unmarshal(body, &req))
		s.json(w, http.StatusOK, map[string]any{
			"success": true, "code": "0", "message": "success",
			"data": map[string]int{"freeDiskSize": 1536, "diskSize": 2048},
		})
	case "/cloud/file/list":
		s.serveList(w, body)
	case "/cloud/file/create":
		s.serveCreate(w, r, body)
	case "/cloud/file/getUploadUrl":
		s.serveUploadURLs(w, r, body)
	case "/cloud/file/complete":
		s.serveComplete(w, r, body)
	case "/cloud/file/getDownloadUrl":
		var req api.GetDownloadURLRequest
		require.NoError(s.t, json.Unmarshal(body, &req))
		s.json(w, http.StatusOK, map[string]any{
			"success": true, "code": "0", "message": "success",
			"data": map[string]any{"url": s.srv.URL + "/download/" + req.FileID, "cdnUrl": "", "cdnSwitch": false},
		})
	case "/cloud/file/update":
		s.serveRename(w, r, body)
	case "/cloud/file/batchMove":
		s.serveBatch(w, r, body, false)
	case "/cloud/file/batchCopy":
		s.serveBatch(w, r, body, true)
	case "/cloud/recyclebin/batchTrash":
		var req api.FileIDsRequest
		require.NoError(s.t, json.Unmarshal(body, &req))
		s.mu.Lock()
		if s.trashFailures > 0 {
			s.trashFailures--
			s.mu.Unlock()
			s.json(w, http.StatusOK, api.Response{Code: "trash_failed", Message: "the recycle bin is busy"})
			return
		}
		for _, id := range req.FileIDs {
			s.removeFileLocked(id)
		}
		s.mu.Unlock()
		s.json(w, http.StatusOK, api.Response{Success: true, Code: "0", Message: "success"})
	default:
		http.NotFound(w, r)
	}
}

// serveList pages through a folder
func (s *fakeService) serveList(w http.ResponseWriter, body []byte) {
	var req api.ListRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	if req.OrderBy != "updated_at" || req.OrderDirection != "DESC" || req.PageInfo.PageSize != listPageSize {
		s.json(w, http.StatusOK, api.Response{Code: "param", Message: "unexpected listing request"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failLists > 0 {
		s.failLists--
		s.json(w, http.StatusOK, api.Response{Code: "list_failed", Message: "listing is not possible now"})
		return
	}
	files := append([]*api.File(nil), s.dirs[req.ParentFileID]...)
	if s.listingLag > 0 {
		// The service takes a moment to show what has just been written
		s.listingLag--
		files = slices.DeleteFunc(files, func(file *api.File) bool { return file == s.lastAdded })
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Name < files[j].Name })
	start := 0
	if req.PageInfo.PageCursor != "" {
		if _, err := fmt.Sscan(req.PageInfo.PageCursor, &start); err != nil || start > len(files) {
			s.json(w, http.StatusOK, api.Response{Code: "cursor", Message: "bad cursor"})
			return
		}
	}
	end, next := len(files), ""
	if s.pageSize > 0 && start+s.pageSize < len(files) {
		end = start + s.pageSize
		next = fmt.Sprint(end)
		if s.stuckCursor {
			next = "1" // the first cursor again, forever
		}
	}
	data := map[string]any{"nextPageCursor": next}
	if end > start {
		data["items"] = files[start:end]
	}
	s.json(w, http.StatusOK, map[string]any{"success": true, "code": "0", "message": "success", "data": data})
}

// serveCreate makes a folder or starts an upload
func (s *fakeService) serveCreate(w http.ResponseWriter, r *http.Request, body []byte) {
	var kind struct {
		Type string `json:"type"`
	}
	require.NoError(s.t, json.Unmarshal(body, &kind))
	if kind.Type == api.TypeFolder {
		s.serveCreateFolder(w, body)
		return
	}
	if kind.Type != api.TypeFile {
		http.NotFound(w, r)
		return
	}
	var req api.CreateUploadRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	if req.FileRenameMode != "auto_rename" || req.ParallelUpload || req.ContentType != "application/octet-stream" {
		s.json(w, http.StatusOK, api.Response{Code: "param", Message: "unexpected create upload request"})
		return
	}
	// Every part has to be laid out as expected
	for i, part := range req.PartInfos {
		if i >= uploadURLBatchSize || part.PartNumber != int64(i+1) ||
			part.PartSize != min(req.PartInfos[0].PartSize, req.Size-part.ParallelHashCtx.PartOffset) ||
			(i > 0 && part.ParallelHashCtx.PartOffset != req.PartInfos[i-1].ParallelHashCtx.PartOffset+req.PartInfos[0].PartSize) {
			s.json(w, http.StatusOK, api.Response{Code: "parts", Message: "bad partInfos"})
			return
		}
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	upload := &fakeUpload{
		id:     fmt.Sprintf("upload%d", s.nextID),
		fileID: fmt.Sprintf("file%d", s.nextID),
		name:   req.Name,
		dirID:  req.ParentFileID,
		size:   req.Size,
		hash:   req.ContentHash,
		parts:  map[int][]byte{},
	}
	// Like the server, the upload goes by its name unless a file of
	// that name is in the way
	data := map[string]any{
		"fileId": upload.fileID, "fileName": upload.name, "uploadId": upload.id,
		"exist": s.exist, "rapidUpload": s.rapidUpload,
	}
	switch {
	case s.exist:
		// A file of that name with the same content is there already
		if file := s.fileNamedLocked(req.ParentFileID, req.Name); file != nil {
			data["fileId"] = file.FileID
			data["fileName"] = file.Name
		}
	case s.rapidUpload:
		data["fileName"] = s.freeNameLocked(req.ParentFileID, req.Name)
		file := s.newEntryLocked(upload.fileID, upload.name, []byte("made from the hash "+req.ContentHash), false)
		s.dirs[upload.dirID] = append(s.dirs[upload.dirID], file)
		file.Size = req.Size
	default:
		// The file will be stored under the name in the reply, which
		// the server changes when the name asked for is taken
		upload.name = s.freeNameLocked(req.ParentFileID, req.Name)
		data["fileName"] = upload.name
		s.uploads[upload.id] = upload
		parts := make([]map[string]any, 0, len(req.PartInfos))
		for _, part := range req.PartInfos {
			parts = append(parts, map[string]any{"partNumber": part.PartNumber, "uploadUrl": s.partURL(upload.id, int(part.PartNumber))})
		}
		data["partInfos"] = parts
	}
	s.json(w, http.StatusOK, map[string]any{"success": true, "code": "0", "message": "success", "data": data})
}

// freeNameLocked returns name, or name with a suffix added until no
// file in the folder has it; call with mu held
func (s *fakeService) freeNameLocked(dirID, name string) string {
	for suffix := 1; s.fileNamedLocked(dirID, name) != nil; suffix++ {
		name = fmt.Sprintf("%s(%d)", name, suffix)
	}
	return name
}

// partURL returns the URL a part is uploaded to
func (s *fakeService) partURL(uploadID string, number int) string {
	return fmt.Sprintf("%s/part/%s/%d", s.srv.URL, uploadID, number)
}

// serveCreateFolder makes a folder
func (s *fakeService) serveCreateFolder(w http.ResponseWriter, body []byte) {
	var req api.CreateFolderRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	if req.FileRenameMode != "force_rename" {
		s.json(w, http.StatusOK, api.Response{Code: "param", Message: "unexpected create folder request"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	folder := &api.File{
		FileID:    fmt.Sprintf("folder%d", s.nextID),
		Name:      req.Name,
		Type:      api.TypeFolder,
		CreatedAt: "2024-05-06T07:08:09.000+08:00",
		UpdatedAt: "2024-05-06T07:08:09.123+08:00",
	}
	s.dirs[req.ParentFileID] = append(s.dirs[req.ParentFileID], folder)
	s.dirs[folder.FileID] = nil
	data := map[string]any{}
	if s.folderID {
		data["fileId"] = folder.FileID
		data["fileName"] = folder.Name
	}
	s.json(w, http.StatusOK, map[string]any{"success": true, "code": "0", "message": "success", "data": data})
}

// serveUploadURLs hands out the upload URLs of the parts asked for
func (s *fakeService) serveUploadURLs(w http.ResponseWriter, r *http.Request, body []byte) {
	var req api.GetUploadURLRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	if req.CommonAccountInfo.Account != testAccount || req.CommonAccountInfo.AccountType != 1 {
		s.json(w, http.StatusOK, api.Response{Code: "account", Message: "expected the account in commonAccountInfo"})
		return
	}
	s.mu.Lock()
	upload := s.uploads[req.UploadID]
	s.mu.Unlock()
	if upload == nil || upload.fileID != req.FileID || len(req.PartInfos) == 0 {
		http.NotFound(w, r)
		return
	}
	parts := make([]map[string]any, 0, len(req.PartInfos))
	for _, part := range req.PartInfos {
		parts = append(parts, map[string]any{"partNumber": part.PartNumber, "uploadUrl": s.partURL(upload.id, int(part.PartNumber))})
	}
	s.json(w, http.StatusOK, map[string]any{
		"success": true, "code": "0", "message": "success",
		"data": map[string]any{"fileId": upload.fileID, "uploadId": upload.id, "partInfos": parts},
	})
}

// serveComplete finishes an upload, which puts the file into the
// folder, under a name of the server's choosing
func (s *fakeService) serveComplete(w http.ResponseWriter, r *http.Request, body []byte) {
	var req api.CompleteUploadRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	s.mu.Lock()
	defer s.mu.Unlock()
	upload := s.uploads[req.UploadID]
	if upload == nil || upload.fileID != req.FileID {
		http.NotFound(w, r)
		return
	}
	if s.completeFailures > 0 {
		s.completeFailures--
		s.json(w, http.StatusOK, api.Response{Code: "complete_failed", Message: "can't complete the upload now"})
		return
	}
	if req.ContentHash != upload.hash {
		s.json(w, http.StatusOK, api.Response{Code: "hash", Message: "expected the content hash the upload was created with"})
		return
	}
	contents := joinParts(upload)
	if req.ContentHash != "" && sha256Of(string(contents)) != req.ContentHash {
		s.json(w, http.StatusOK, api.Response{Code: "hash", Message: "the content doesn't match its hash"})
		return
	}
	if int64(len(contents)) != upload.size {
		s.json(w, http.StatusOK, api.Response{Code: "size", Message: "uploaded the wrong number of bytes"})
		return
	}
	file := s.newEntryLocked(upload.fileID, upload.name, contents, false)
	s.dirs[upload.dirID] = append(s.dirs[upload.dirID], file)
	delete(s.uploads, upload.id)
	s.json(w, http.StatusOK, api.Response{Success: true, Code: "0", Message: "success"})
}

// joinParts returns the content of an upload, part by part
func joinParts(upload *fakeUpload) []byte {
	var contents []byte
	for number := 1; number <= len(upload.parts); number++ {
		contents = append(contents, upload.parts[number]...)
	}
	return contents
}

// serveRename renames a file or folder
func (s *fakeService) serveRename(w http.ResponseWriter, r *http.Request, body []byte) {
	var req api.UpdateFileRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	s.mu.Lock()
	defer s.mu.Unlock()
	file, dirID := s.findFileLocked(req.FileID)
	if file == nil {
		http.NotFound(w, r)
		return
	}
	if s.renameFailures[req.FileID] > 0 {
		delete(s.renameFailures, req.FileID)
		s.json(w, http.StatusOK, api.Response{Code: "rename_failed", Message: "can't rename the file now"})
		return
	}
	if s.nameFailures[req.Name] > 0 {
		delete(s.nameFailures, req.Name)
		s.json(w, http.StatusOK, api.Response{Code: "rename_failed", Message: "can't rename to that name now"})
		return
	}
	if taken := s.fileNamedLocked(dirID, req.Name); taken != nil && taken != file {
		s.json(w, http.StatusOK, api.Response{Code: "name", Message: "name is taken"})
		return
	}
	file.Name = req.Name
	s.json(w, http.StatusOK, api.Response{Success: true, Code: "0", Message: "success"})
}

// serveBatch moves or copies entries into another folder
func (s *fakeService) serveBatch(w http.ResponseWriter, r *http.Request, body []byte, copy bool) {
	var req api.BatchRequest
	require.NoError(s.t, json.Unmarshal(body, &req))
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.dirs[req.ToParentFileID]; !ok {
		http.NotFound(w, r)
		return
	}
	// A refused request doesn't do anything, but is on record
	if failures := &s.copyFailures; copy && *failures > 0 {
		*failures--
		s.json(w, http.StatusOK, api.Response{Code: "copy_failed", Message: "can't copy now"})
		return
	}
	if failures := &s.moveFailures; !copy && *failures > 0 {
		*failures--
		s.json(w, http.StatusOK, api.Response{Code: "move_failed", Message: "can't move now"})
		return
	}
	// Some services allow one file per name only
	if s.noDuplicates {
		for _, id := range req.FileIDs {
			file, _ := s.findFileLocked(id)
			if file != nil && !file.IsDir() {
				if taken := s.fileNamedLocked(req.ToParentFileID, file.Name); taken != nil && taken != file {
					s.json(w, http.StatusOK, api.Response{Code: "name_taken", Message: "a file of that name is in the folder already"})
					return
				}
			}
		}
	}
	for _, id := range req.FileIDs {
		file, _ := s.findFileLocked(id)
		if file == nil {
			http.NotFound(w, r)
			return
		}
		if !copy {
			s.removeFileLocked(id)
			s.dirs[req.ToParentFileID] = append(s.dirs[req.ToParentFileID], file)
			s.lastAdded = file
			continue
		}
		s.nextID++
		clone := *file
		clone.FileID = fmt.Sprintf("file%d", s.nextID)
		s.contents[clone.FileID] = s.contents[id]
		if s.autoRenameCopies {
			// Like an upload whose name is taken, the copy goes by
			// another name
			clone.Name = s.freeNameLocked(req.ToParentFileID, file.Name)
		}
		s.dirs[req.ToParentFileID] = append(s.dirs[req.ToParentFileID], &clone)
		s.lastAdded = &clone
	}
	s.json(w, http.StatusOK, api.Response{Success: true, Code: "0", Message: "success"})
}

// servePart takes the upload of a part
func (s *fakeService) servePart(w http.ResponseWriter, r *http.Request, body []byte) {
	fields := strings.Split(strings.TrimPrefix(r.URL.Path, "/part/"), "/")
	number := 0
	if len(fields) != 2 || r.Method != "PUT" {
		http.NotFound(w, r)
		return
	}
	if _, err := fmt.Sscan(fields[1], &number); err != nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	upload := s.uploads[fields[0]]
	expired := s.expiredParts[number]
	delete(s.expiredParts, number)
	fail := s.putFailures > 0
	if fail {
		s.putFailures--
	}
	if upload != nil && !expired && !fail {
		upload.parts[number] = body
	}
	s.mu.Unlock()
	switch {
	case upload == nil:
		http.NotFound(w, r)
	case expired:
		// What the object storage says when the URL has run out
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, "<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>")
	case fail:
		w.WriteHeader(http.StatusInternalServerError)
	}
}

// serveDownload serves the content of a file, with range support
func (s *fakeService) serveDownload(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	contents := s.contents[strings.TrimPrefix(r.URL.Path, "/download/")]
	refuse := s.downloadRefusals > 0
	if refuse {
		s.downloadRefusals--
	}
	s.mu.Unlock()
	if refuse {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if contents == nil {
		http.NotFound(w, r)
		return
	}
	s.mu.Lock()
	whole := s.ignoreRange
	s.mu.Unlock()
	if whole {
		r.Header.Del("Range")
	}
	http.ServeContent(w, r, "file", fstestTime(), bytes.NewReader(contents))
}

// serveTokenRefresh refreshes a token
func (s *fakeService) serveTokenRefresh(w http.ResponseWriter, r *http.Request, body []byte) {
	var req api.TokenRefreshRequest
	require.NoError(s.t, xml.Unmarshal(body, &req))
	if req.ClientType != "656" || req.Account == "" || req.Token == "" {
		s.json(w, http.StatusOK, api.Response{Code: "clienttype", Message: "unexpected token refresh request"})
		return
	}
	w.Header().Set("Content-Type", "application/xml")
	if s.refreshToken == "" {
		_, _ = fmt.Fprint(w, "<root><return>1</return><desc>token is bad</desc></root>")
		return
	}
	s.acceptToken("pc", req.Account, s.refreshToken)
	_, _ = fmt.Fprint(w, "<root><return>0</return><token>"+s.refreshToken+"</token><expiretime>3600</expiretime><accessToken>x</accessToken><desc>success</desc></root>")
}

// The two helpers below undo and make the encryption of the third
// party login. They are written straight on the standard library so
// that they share no code with the backend.

// fakeDecryptLogin undoes the encryption of a third party login request
// and returns its fields and its JSON text
func fakeDecryptLogin(t *testing.T, body string, key []byte) (map[string]any, []byte) {
	raw, err := base64.StdEncoding.DecodeString(body)
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(raw), 32)
	require.Zero(t, len(raw)%16)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	plain := make([]byte, len(raw)-16)
	cipher.NewCBCDecrypter(block, raw[:16]).CryptBlocks(plain, raw[16:])
	padding := int(plain[len(plain)-1])
	require.Greater(t, padding, 0)
	require.LessOrEqual(t, padding, 16)
	jsonText := plain[:len(plain)-padding]
	var fields map[string]any
	require.NoError(t, json.Unmarshal(jsonText, &fields))
	return fields, jsonText
}

// fakeEncryptLogin makes an encrypted third party login reply carrying
// inner, which is wrapped in a second AES layer
func fakeEncryptLogin(t *testing.T, inner map[string]string, key1, key2 []byte) string {
	// Layer 2: AES ECB with PKCS#7 padding, as hex
	plain, err := json.Marshal(inner)
	require.NoError(t, err)
	block2, err := aes.NewCipher(key2)
	require.NoError(t, err)
	padded := append(plain, bytes.Repeat([]byte{byte(16 - len(plain)%16)}, 16-len(plain)%16)...)
	wrapped := make([]byte, len(padded))
	for i := 0; i < len(padded); i += 16 {
		block2.Encrypt(wrapped[i:i+16], padded[i:i+16])
	}
	outer, err := json.Marshal(map[string]string{"data": hex.EncodeToString(wrapped), "result": "0"})
	require.NoError(t, err)
	// Layer 1: AES CBC with a random IV in front of the ciphertext
	block1, err := aes.NewCipher(key1)
	require.NoError(t, err)
	iv := []byte("0123456789abcdef")
	padded = append(outer, bytes.Repeat([]byte{byte(16 - len(outer)%16)}, 16-len(outer)%16)...)
	out := append([]byte{}, iv...)
	out = append(out, make([]byte, len(padded))...)
	cipher.NewCBCEncrypter(block1, iv).CryptBlocks(out[len(iv):], padded)
	return base64.StdEncoding.EncodeToString(out)
}

// serveThirdLogin turns an artifact into an authorization
func (s *fakeService) serveThirdLogin(w http.ResponseWriter, r *http.Request, body []byte) {
	fields, _ := fakeDecryptLogin(s.t, string(body), loginKey1)
	s.mu.Lock()
	bad := s.badArtifact
	s.mu.Unlock()
	if bad || fields["dycpwd"] != "ARTIFACT-1" {
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprint(w, fakeEncryptLogin(s.t, map[string]string{"result": "1", "resultDesc": "bad artifact"}, loginKey1, loginKey2))
		return
	}
	token := fmt.Sprintf("t1|t2|t3|%d", time.Now().Add(30*24*time.Hour).UnixMilli())
	s.acceptToken("pc", testAccount, token)
	_, _ = fmt.Fprint(w, fakeEncryptLogin(s.t, map[string]string{
		"authToken": token, "account": testAccount, "userDomainId": "udid-1",
	}, loginKey1, loginKey2))
}

// fakeMailObject is the XML the backend sends to 139 Mail
type fakeMailObject struct {
	XMLName xml.Name `xml:"object"`
	Fields  []struct {
		Name  string `xml:"name,attr"`
		Value string `xml:",chardata"`
	} `xml:"string"`
}

// fields returns the string elements of the document by name
func (o fakeMailObject) fields() map[string]string {
	fields := map[string]string{}
	for _, field := range o.Fields {
		fields[field.Name] = field.Value
	}
	return fields
}

// serveMailLogin is the password login of 139 Mail
func (s *fakeService) serveMailLogin(w http.ResponseWriter, r *http.Request, body []byte) {
	if r.Method != "POST" {
		http.NotFound(w, r)
		return
	}
	form, err := url.ParseQuery(string(body))
	require.NoError(s.t, err)
	s.mu.Lock()
	risk := s.riskCode
	s.mu.Unlock()
	if sha1Hex("fetion.com.cn:"+testPass) != form.Get("Password") {
		http.Error(w, "wrong password", http.StatusForbidden)
		return
	}
	sid := s.newSession(w)
	location := "https://mail.10086.cn/appmail?sid=" + sid
	if risk != "" {
		location = "https://mail.10086.cn/default.html?ec=" + risk
	}
	http.Redirect(w, r, location, http.StatusFound)
}

// serveMail is the SMS and the artifact endpoints of 139 Mail
func (s *fakeService) serveMail(w http.ResponseWriter, r *http.Request, body []byte) {
	switch r.URL.Path {
	case "/mail/s":
		var doc fakeMailObject
		require.NoError(s.t, xml.Unmarshal(body, &doc))
		fields := doc.fields()
		s.mu.Lock()
		want := s.smsCode
		s.mu.Unlock()
		switch r.URL.Query().Get("func") {
		case "login:sendSmsCodeByScene":
			if fields["loginName"] == "" || fields["clientId"] != mailClientID || fields["scene"] == "" {
				s.json(w, http.StatusOK, map[string]string{"code": "PML401010002", "summary": "bad parameters"})
				return
			}
			s.json(w, http.StatusOK, map[string]string{"code": "S_OK", "summary": "success"})
		case "/login/inlogin.action":
			if fields["loginPassword"] != sha1Hex("fetion.com.cn:"+want) {
				s.json(w, http.StatusOK, map[string]string{"code": "S401", "summary": "wrong code"})
				return
			}
			sid := s.newSession(w)
			s.json(w, http.StatusOK, map[string]any{"code": "S_OK", "var": map[string]string{"loginSuccessUrl": "https://mail.10086.cn/appmail?sid=" + sid}})
		default:
			http.NotFound(w, r)
		}
	case "/mail/setting/s":
		query := r.URL.Query()
		if query.Get("func") != "umc:getArtifact" || query.Get("sid") == "" || query.Get("cguid") == "" {
			s.json(w, http.StatusOK, map[string]string{"code": "S401", "summary": "bad artifact request"})
			return
		}
		// The RMKEY cookie belongs to the session it was made with
		sid := query.Get("sid")
		if cookie := r.Header.Get("Cookie"); sid != "SID-"+strings.TrimPrefix(cookie, "RMKEY=rm-") {
			s.json(w, http.StatusOK, map[string]string{"code": "S401", "summary": "expected only the RMKEY cookie of the session, got " + cookie})
			return
		}
		s.mu.Lock()
		refused := sid == s.refuseSID
		s.mu.Unlock()
		if refused {
			s.json(w, http.StatusOK, map[string]string{"code": "S401", "summary": "the session has run out"})
			return
		}
		s.json(w, http.StatusOK, map[string]any{"code": "S_OK", "var": map[string]string{"artifact": "ARTIFACT-1"}})
	default:
		http.NotFound(w, r)
	}
}

// ------------------------------------------------------------
// Signing and headers

// TestCalSign checks the request signature against vectors worked out
// with the JavaScript of the web client: the body is percent encoded
// with encodeURIComponent, its characters are sorted and base64 encoded
// and two MD5 sums are folded into an upper case one.
func TestCalSign(t *testing.T) {
	for _, tc := range []struct{ body, ts, rand, want string }{
		{`{"parentFileId":"/","pageInfo":{"pageCursor":"","pageSize":100}}`, "2024-01-02 03:04:05", "AbCdEfGhIjKlMnOp", "C511C39FA2C6F5BA3F4202BCCF410687"},
		{`{"name":"测试 文件(1).txt?&#/","size":123}`, "2024-01-02 03:04:05", "AbCdEfGhIjKlMnOp", "94FA5E12345BB8A47874B6D4EFFF0312"},
		{`{"name":"emoji 😀 ünïcode +50%","ok":true}`, "1999-12-31 23:59:59", "zzzzzzzzzzzzzzzz", "A0A449509FC2107169319405F414F412"},
		{"", "2024-01-02 03:04:05", "AbCdEfGhIjKlMnOp", "A1F34210A154E7D4A1D32DF119EF0109"},
	} {
		got := calSign(tc.body, tc.ts, tc.rand)
		if got != tc.want {
			t.Errorf("calSign(%q, %q, %q) = %s, want %s", tc.body, tc.ts, tc.rand, got, tc.want)
		}
	}
}

// TestURIComponent checks the percent encoding against what
// encodeURIComponent produces
func TestURIComponent(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{`{"name":"测试 文件(1).txt?&#/","size":123}`, `%7B%22name%22%3A%22%E6%B5%8B%E8%AF%95%20%E6%96%87%E4%BB%B6(1).txt%3F%26%23%2F%22%2C%22size%22%3A123%7D`},
		{"azAZ09-_.!~*'()", "azAZ09-_.!~*'()"},
		{"a+b/c=d%e", "a%2Bb%2Fc%3Dd%25e"},
		{`<>&:"`, "%3C%3E%26%3A%22"},
	} {
		if got := encodeURIComponent(tc.in); got != tc.want {
			t.Errorf("encodeURIComponent(%q) = %s, want %s", tc.in, got, tc.want)
		}
	}
}

// TestClientInfo checks the X-Yun-Client-Info header of both client types
func TestClientInfo(t *testing.T) {
	f := &Fs{opt: &Options{}}
	const tail = "|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||"
	f.opt.ClientType = clientTypeWeb
	if got := f.clientInfo(); got != "||9"+tail {
		t.Errorf("web clientInfo = %q", got)
	}
	f.opt.ClientType = clientTypePC
	if got := f.clientInfo(); got != "||13"+tail {
		t.Errorf("pc clientInfo = %q", got)
	}
	f.opt.ClientType = "something else"
	if got := f.clientInfo(); got != "||9"+tail {
		t.Errorf("unknown client type clientInfo = %q", got)
	}
}

// TestSignedRequests checks the headers and the signature of requests
// to both kinds of endpoint. The fake service refuses a signature
// which doesn't match the body it received.
func TestSignedRequests(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)

	err := f.queryRoutePolicy(ctx)
	require.NoError(t, err)
	assert.Equal(t, s.srv.URL+"/cloud", f.ep.cloudAPI, "should pick the personal cloud host")

	_, err = f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.NoError(t, err)

	// The user service gets the older set of headers
	route := s.callsTo("/user/route/qryRoutePolicy")
	require.Len(t, route, 1)
	for _, header := range []string{"Origin", "Referer", "Inner-Hcy-Router-Https", "Cms-Device", "Mcloud-Channel", "Mcloud-Client", "Mcloud-Sign", "Mcloud-Version", "X-DeviceInfo", "X-Huawei-Channelsrc", "X-Inner-Ntwk", "X-M4C-Caller", "X-M4C-Src", "X-Svctype"} {
		assert.NotEmpty(t, route[0].header.Get(header), "route policy request should send %s", header)
	}
	assert.Empty(t, route[0].header.Get("Caller"), "the user service doesn't get the cloud headers")
	assert.Equal(t, "https://yun.139.com", route[0].header.Get("Origin"))
	assert.Equal(t, "https://yun.139.com/w/", route[0].header.Get("Referer"))
	assert.Equal(t, "1", route[0].header.Get("X-Svctype"))
	assert.Equal(t, jsonContentType, route[0].header.Get("Content-Type"))
	assert.Equal(t, "Basic "+f.authorization, route[0].header.Get("Authorization"))
	var routeReq api.RoutePolicyRequest
	require.NoError(t, json.Unmarshal(route[0].body, &routeReq))
	assert.Equal(t, testAccount, routeReq.UserInfo.AccountName)

	// The personal cloud gets the full set
	list := s.callsTo("/cloud/file/list")
	require.Len(t, list, 1)
	for _, header := range []string{"Caller", "Cms-Device", "Mcloud-Channel", "Mcloud-Client", "Mcloud-Route", "Mcloud-Sign", "Mcloud-Version", "X-Yun-Api-Version", "X-Yun-App-Channel", "X-Yun-Channel-Source", "X-Yun-Client-Info", "X-Yun-Module-Type", "X-Yun-Svc-Type", "X-DeviceInfo", "X-Huawei-Channelsrc", "X-Inner-Ntwk", "X-M4C-Caller", "X-M4C-Src", "X-Svctype"} {
		assert.NotEmpty(t, list[0].header.Get(header), "cloud request should send %s", header)
	}
	assert.Equal(t, "web", list[0].header.Get("Caller"))
	assert.Equal(t, "001", list[0].header.Get("Mcloud-Route"))
	assert.Equal(t, "100", list[0].header.Get("X-Yun-Module-Type"))
	assert.Equal(t, "1", list[0].header.Get("X-Svctype"))
	assert.Equal(t, "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||", list[0].header.Get("X-Yun-Client-Info"))
	assert.Equal(t, "application/json, text/plain, */*", list[0].header.Get("Accept"))
	assert.Equal(t, jsonContentType, list[0].header.Get("Content-Type"))

	// The signature is checked against the body by the fake, but make
	// sure the timestamp has the shape the service expects
	sign := strings.Split(list[0].header.Get("Mcloud-Sign"), ",")
	require.Len(t, sign, 3)
	ts, err := time.ParseInLocation(signTimestampLayout, sign[0], chinaLocal)
	require.NoError(t, err)
	assert.Less(t, time.Since(ts).Abs(), time.Minute)
	assert.Len(t, sign[1], 16)

	// The pc client type is reported when it is configured
	f.opt.ClientType = clientTypePC
	_, err = f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.NoError(t, err)
	list = s.callsTo("/cloud/file/list")
	assert.Equal(t, "||13|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||", list[1].header.Get("X-Yun-Client-Info"))
}

// TestAPIErrors checks how failed requests surface
func TestAPIErrors(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)

	// A request the API refuses for a reason of its own isn't retried
	// at the expense of the authorization
	s.failLists = 1
	_, err := f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "listing is not possible now")
	assert.Empty(t, s.callsTo("/tellin/authTokenRefresh.do"))

	// An authorization which is rejected for good is renewed once and
	// then the failure is reported, saying why it couldn't be renewed
	s.forgetTokens()
	before := len(s.callsTo("/cloud/file/list"))
	_, err = f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "登录失效", "the error of the service should be reported")
	assert.Contains(t, err.Error(), "no user and pass to log in with")
	assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1, "the token is refreshed once")
	assert.Len(t, s.callsTo("/cloud/file/list"), before+2, "and the request is repeated once")

	// The next request doesn't try to renew the authorization again
	// straight away, but reports the same failure
	_, err = f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no user and pass to log in with")
	assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1)
}

// TestListPagination checks listings are paged and the entries are converted
func TestListPagination(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)

	// A name which needs encoding on the wire, and one which doesn't
	encoded := defaultEncoding.FromStandardName("file:name?.txt")
	assert.NotEqual(t, "file:name?.txt", encoded, "the default encoding should encode the name")
	_ = s.addFolder(rootID, "aaa")
	_ = s.addFile(rootID, encoded, []byte("colon question"))
	_ = s.addFile(rootID, "hello.txt", []byte("hello"))
	folder := s.addFolder(rootID, "sub dir")
	_ = s.addFile(folder.FileID, "nested.txt", []byte("0123456789"))
	_ = s.addFile(rootID, "zzz.txt", []byte("last"))
	s.pageSize = 2

	entries, err := f.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, entries, 5)

	var paths []string
	for _, entry := range entries {
		paths = append(paths, entry.Remote())
	}
	assert.ElementsMatch(t, []string{"aaa", "file:name?.txt", "hello.txt", "sub dir", "zzz.txt"}, paths)

	wantTime, err := time.Parse(time.RFC3339, "2024-05-06T07:08:09.123+08:00")
	require.NoError(t, err)
	byName := map[string]fs.DirEntry{}
	for _, entry := range entries {
		byName[entry.Remote()] = entry
	}
	for _, want := range []struct {
		name string
		id   string
		size int64 // of a file
	}{
		{"aaa", "folder1", 0},
		{"file:name?.txt", "file2", int64(len("colon question"))},
		{"hello.txt", "file3", int64(len("hello"))},
		{"sub dir", folder.FileID, 0},
		{"zzz.txt", "file6", int64(len("last"))},
	} {
		entry, ok := byName[want.name]
		require.True(t, ok, "the listing should have %q", want.name)
		assert.Equal(t, wantTime, entry.ModTime(ctx), want.name)
		if _, isDir := entry.(*fs.Dir); isDir {
			assert.Equal(t, want.id, entry.(*fs.Dir).ID(), want.name)
			continue
		}
		o := entry.(*Object)
		assert.Equal(t, want.id, objectID(o), want.name)
		assert.Equal(t, want.size, o.Size(), want.name)
		sum, err := o.Hash(ctx, hash.SHA256)
		assert.NoError(t, err)
		assert.Empty(t, sum, "listings don't return hashes")
	}

	// Three pages: the cursor is where the next page starts
	list := s.callsTo("/cloud/file/list")
	require.Len(t, list, 3)
	var cursors []string
	for _, call := range list {
		var req api.ListRequest
		require.NoError(t, json.Unmarshal(call.body, &req))
		assert.Equal(t, rootID, req.ParentFileID)
		assert.Equal(t, []string{"Small", "Large"}, req.ImageThumbnailStyleList)
		cursors = append(cursors, req.PageInfo.PageCursor)
	}
	assert.Equal(t, []string{"", "2", "4"}, cursors)

	// Looking a file up uses the encoding both ways
	obj, err := f.NewObject(ctx, "file:name?.txt")
	require.NoError(t, err)
	assert.Equal(t, "file2", objectID(obj))
	_, err = f.NewObject(ctx, "missing.txt")
	assert.ErrorIs(t, err, fs.ErrorObjectNotFound)
	_, err = f.NewObject(ctx, "sub dir")
	assert.ErrorIs(t, err, fs.ErrorIsDir)
	obj, err = f.NewObject(ctx, "sub dir/nested.txt")
	require.NoError(t, err)
	assert.Equal(t, int64(10), obj.Size())

	// The directory cache knows the subdirectory, so listing it makes
	// a single request
	before := len(s.callsTo("/cloud/file/list"))
	entries, err = f.List(ctx, "sub dir")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "sub dir/nested.txt", entries[0].Remote())
	assert.Equal(t, before+1, len(s.callsTo("/cloud/file/list")))
}

// TestListStuckCursor makes sure a cursor which never changes ends the listing
func TestListStuckCursor(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	_ = s.addFile(rootID, "a.txt", []byte("a"))
	_ = s.addFile(rootID, "b.txt", []byte("b"))
	s.pageSize = 1
	s.stuckCursor = true
	entries, err := f.List(testContext(t), "")
	require.NoError(t, err)
	// The second page is read, as its cursor is new, and then the
	// listing ends although the service says there is more
	require.Len(t, entries, 2)
	assert.Len(t, s.callsTo("/cloud/file/list"), 2)
}

// TestMkdir checks folders are made with the right requests and cached
func TestMkdir(t *testing.T) {
	for _, withID := range []bool{true, false} {
		t.Run(fmt.Sprint("reply with ID ", withID), func(t *testing.T) {
			s := newFakeService(t)
			s.folderID = withID
			f, _ := s.newFs(t, nil)
			ctx := testContext(t)
			err := f.Mkdir(ctx, "parent/child dir")
			require.NoError(t, err)
			creates := s.callsTo("/cloud/file/create")
			require.Len(t, creates, 2)
			var first, second api.CreateFolderRequest
			require.NoError(t, json.Unmarshal(creates[0].body, &first))
			require.NoError(t, json.Unmarshal(creates[1].body, &second))
			assert.Equal(t, api.CreateFolderRequest{ParentFileID: rootID, Name: "parent", Type: api.TypeFolder, FileRenameMode: "force_rename"}, first)
			assert.Equal(t, "folder1", second.ParentFileID)
			assert.Equal(t, "child dir", second.Name)
			// The cache looks each folder up in its parent before it is
			// made; without an ID in the reply, each new folder has to be
			// looked up as well
			lists := len(s.callsTo("/cloud/file/list"))
			if withID {
				assert.Equal(t, 2, lists)
			} else {
				assert.Equal(t, 4, lists)
			}
			id, ok := f.dirCache.Get("parent/child dir")
			require.True(t, ok)
			assert.Equal(t, "folder2", id)
			// A second time nothing is made
			require.NoError(t, f.Mkdir(ctx, "parent/child dir"))
			assert.Len(t, s.callsTo("/cloud/file/create"), 2)
		})
	}
}

// TestRmdirAndPurge checks directories are only removed when they may be
func TestRmdirAndPurge(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	empty := s.addFolder(rootID, "empty")
	full := s.addFolder(rootID, "full")
	_ = s.addFile(full.FileID, "something.txt", []byte("x"))

	// The top level folder can't be removed
	assert.Error(t, f.Rmdir(ctx, ""), "should refuse to remove the root")

	err := f.Rmdir(ctx, "full")
	assert.ErrorIs(t, err, fs.ErrorDirectoryNotEmpty)
	assert.Empty(t, s.callsTo("/cloud/recyclebin/batchTrash"), "should not trash a folder which isn't empty")

	require.NoError(t, f.Rmdir(ctx, "empty"))
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	var req api.FileIDsRequest
	require.NoError(t, json.Unmarshal(trash[0].body, &req))
	assert.Equal(t, []string{empty.FileID}, req.FileIDs)

	// Purge takes the folder and everything in it
	require.NoError(t, f.Purge(ctx, "full"))
	trash = s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 2)
	require.NoError(t, json.Unmarshal(trash[1].body, &req))
	assert.Equal(t, []string{full.FileID}, req.FileIDs)
	_, ok := f.dirCache.Get("full")
	assert.False(t, ok, "the cache should forget the removed folder")
}

// TestRemove trashes an object
func TestRemove(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	file := s.addFile(rootID, "gone.txt", []byte("bye"))
	obj, err := f.NewObject(ctx, "gone.txt")
	require.NoError(t, err)
	require.NoError(t, obj.Remove(ctx))
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	assert.JSONEq(t, `{"fileIds":["`+file.FileID+`"]}`, string(trash[0].body))
	s.mu.Lock()
	left, _ := s.findFileLocked(file.FileID)
	s.mu.Unlock()
	assert.Nil(t, left)
}

// TestOpen checks downloads, ranged or not, and that a download URL
// which has run out is replaced
func TestOpen(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	contents := random.String(100)
	_ = s.addFile(rootID, "empty.txt", nil)
	full := s.addFile(rootID, "full.txt", []byte(contents))

	obj, err := f.NewObject(ctx, "empty.txt")
	require.NoError(t, err)
	sum, err := obj.Hash(ctx, hash.SHA256)
	require.NoError(t, err)
	assert.Equal(t, emptySHA256, sum, "the hash of an empty file is known")
	in, err := obj.Open(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	assert.Empty(t, data)
	assert.Empty(t, s.callsTo("/cloud/file/getDownloadUrl"), "an empty file needs no download URL")

	obj, err = f.NewObject(ctx, "full.txt")
	require.NoError(t, err)
	in, err = obj.Open(ctx, &fs.RangeOption{Start: 10, End: 19})
	require.NoError(t, err)
	data, err = io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	assert.Equal(t, contents[10:20], string(data))
	downloads := s.callsTo("/download/" + full.FileID)
	require.Len(t, downloads, 1)
	assert.Equal(t, "bytes=10-19", downloads[0].header.Get("Range"))
	assert.Empty(t, downloads[0].header.Get("Authorization"), "the download URL carries its own credential")
	assert.Empty(t, downloads[0].header.Get("Mcloud-Sign"))

	// A download URL which is refused has a new one fetched, once
	s.downloadRefusals = 1
	in, err = obj.Open(ctx)
	require.NoError(t, err)
	data, err = io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	assert.Equal(t, contents, string(data))
	assert.Len(t, s.callsTo("/cloud/file/getDownloadUrl"), 3, "one URL for the range read, then a fresh one")

	// A range which isn't honoured is an error, rather than the whole
	// file being read in place of the range
	s.ignoreRange = true
	_, err = obj.Open(ctx, &fs.RangeOption{Start: 10, End: 19})
	require.Error(t, err)
	assert.True(t, errors.Is(err, fs.ErrorRangeIgnored), "%v", err)

	// The other hash types aren't supported
	_, err = obj.Hash(ctx, hash.MD5)
	assert.ErrorIs(t, err, hash.ErrUnsupported)
}

// TestAbout checks the disk quota is asked for with the user domain ID
func TestAbout(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	usage, err := f.About(ctx)
	require.NoError(t, err)
	require.NotNil(t, usage.Total)
	assert.Equal(t, int64(2048*1024*1024), *usage.Total)
	require.NotNil(t, usage.Free)
	assert.Equal(t, int64(1536*1024*1024), *usage.Free)
	require.NotNil(t, usage.Used)
	assert.Equal(t, int64(512*1024*1024), *usage.Used)
	quota := s.callsTo("/user/disk/quota/detail")
	require.Len(t, quota, 1)
	assert.JSONEq(t, `{"userDomainId":"udid-`+testAccount+`"}`, string(quota[0].body))
	assert.Equal(t, "https://yun.139.com/w/", quota[0].header.Get("Referer"))

	// Without the ID of the user domain there is nothing to ask
	f.userDomainID = ""
	_, err = f.About(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "user_domain_id")
}

// mutationCall describes a request which changed, or tried to change,
// a file: its kind and, for a rename, the file and the name asked for
type mutationCall struct {
	kind   string // copy, move, rename or trash
	fileID string
	name   string
}

// String returns the call as "copy", "move", "trash file" or
// "rename file -> name"
func (m mutationCall) String() string {
	switch m.kind {
	case "rename":
		return fmt.Sprintf("rename %s -> %s", m.fileID, m.name)
	case "trash":
		return "trash " + m.fileID
	}
	return m.kind
}

// mutations returns, in the order they arrived, the requests which
// changed or tried to change files, refused ones included
func (s *fakeService) mutations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, call := range s.calls {
		switch call.path {
		case "/cloud/file/batchCopy":
			out = append(out, (mutationCall{kind: "copy"}).String())
		case "/cloud/file/batchMove":
			out = append(out, (mutationCall{kind: "move"}).String())
		case "/cloud/file/update":
			var req api.UpdateFileRequest
			require.NoError(s.t, json.Unmarshal(call.body, &req))
			out = append(out, (mutationCall{kind: "rename", fileID: req.FileID, name: req.Name}).String())
		case "/cloud/recyclebin/batchTrash":
			var req api.FileIDsRequest
			require.NoError(s.t, json.Unmarshal(call.body, &req))
			for _, id := range req.FileIDs {
				out = append(out, (mutationCall{kind: "trash", fileID: id}).String())
			}
		}
	}
	return out
}

// tidy replaces the random part of temporary names, so that traces
// and listings can be compared with
func tidy(items []string) []string {
	out := make([]string, len(items))
	for i, item := range items {
		out[i] = tempNameRandom.ReplaceAllString(item, ".XXXXXXXX${1}")
	}
	return out
}

var tempNameRandom = regexp.MustCompile(`\.[A-Za-z0-9]{8}(\.rclonetmp)`)

// namedFile returns the ID of the file called name in a folder, or ""
func (s *fakeService) namedFile(dirID, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if file := s.fileNamedLocked(dirID, name); file != nil {
		return file.FileID
	}
	return ""
}

// TestMove checks the requests which move and rename a file. Whatever
// is at the destination already is left alone until the source is in
// place, so that a failure leaves the old file or the source under
// the right name.
func TestMove(t *testing.T) {
	ctx := testContext(t)
	// A source file and, next to it, a folder to move it to
	newSetup := func(t *testing.T) (*fakeService, *Fs, *api.File, *api.File) {
		s := newFakeService(t)
		f, _ := s.newFs(t, nil)
		src := s.addFile(rootID, "src.txt", []byte("contents"))
		dstDir := s.addFolder(rootID, "dst")
		return s, f, src, dstDir
	}
	move := func(t *testing.T, f *Fs, remote string) (fs.Object, error) {
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		return f.Move(ctx, obj, remote)
	}

	t.Run("rename", func(t *testing.T) {
		s, f, src, _ := newSetup(t)
		moved, err := move(t, f, "renamed.txt")
		require.NoError(t, err)
		assert.Equal(t, "renamed.txt", moved.Remote())
		assert.Equal(t, src.FileID, objectID(moved))
		assert.Equal(t, int64(8), moved.Size())
		assert.Equal(t, []string{"rename " + src.FileID + " -> renamed.txt"}, s.mutations())
		assert.Equal(t, src.FileID, s.namedFile(rootID, "renamed.txt"))
		assert.Equal(t, "contents", mustRead(moved, t))
	})

	t.Run("rename over an existing file", func(t *testing.T) {
		s, f, src, _ := newSetup(t)
		old := s.addFile(rootID, "renamed.txt", []byte("old"))
		moved, err := move(t, f, "renamed.txt")
		require.NoError(t, err)
		// The old file goes out of the way, then the source takes its
		// name, and only then is the old file deleted
		assert.Equal(t, []string{
			"rename " + old.FileID + " -> renamed.txt.XXXXXXXX.rclonetmp",
			"rename " + src.FileID + " -> renamed.txt",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, src.FileID, objectID(moved))
		assert.Equal(t, src.FileID, s.namedFile(rootID, "renamed.txt"))
		assert.Equal(t, "", s.namedFile(rootID, "src.txt"))
		assert.Equal(t, []string{"dst", "renamed.txt"}, s.names(rootID))
	})

	t.Run("renaming into place fails", func(t *testing.T) {
		s, f, src, _ := newSetup(t)
		old := s.addFile(rootID, "renamed.txt", []byte("old"))
		s.nameFailures["renamed.txt"] = 1
		_, err := move(t, f, "renamed.txt")
		require.Error(t, err)
		// The old file gets its name back, and the source keeps its own
		assert.Equal(t, []string{
			"rename " + old.FileID + " -> renamed.txt.XXXXXXXX.rclonetmp",
			"rename " + src.FileID + " -> renamed.txt",
			"rename " + old.FileID + " -> renamed.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, old.FileID, s.namedFile(rootID, "renamed.txt"), "the old destination survives")
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"), "and so does the source")
		assert.ElementsMatch(t, []string{"dst", "renamed.txt", "src.txt"}, s.names(rootID))
	})

	t.Run("the old file can't be deleted", func(t *testing.T) {
		s, f, src, _ := newSetup(t)
		old := s.addFile(rootID, "renamed.txt", []byte("old"))
		s.trashFailures = 1
		moved, err := move(t, f, "renamed.txt")
		// The source is in place: that is what was asked for. The old
		// file is left under another name, which is in the log.
		require.NoError(t, err)
		assert.Equal(t, src.FileID, objectID(moved))
		assert.Equal(t, src.FileID, s.namedFile(rootID, "renamed.txt"))
		assert.ElementsMatch(t, []string{"dst", "renamed.txt", "renamed.txt.XXXXXXXX.rclonetmp"}, tidy(s.names(rootID)))
		s.mu.Lock()
		left, _ := s.findFileLocked(old.FileID)
		s.mu.Unlock()
		require.NotNil(t, left, "the old file survives, under its other name")
	})

	t.Run("move and rename", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		moved, err := move(t, f, "dst/renamed.txt")
		require.NoError(t, err)
		assert.Equal(t, "dst/renamed.txt", moved.Remote())
		// The source travels under a name of its own
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + src.FileID + " -> renamed.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, src.FileID, s.namedFile(dstDir.FileID, "renamed.txt"))
		assert.Equal(t, []string{"dst"}, s.names(rootID))
		assert.Empty(t, s.callsTo("/cloud/recyclebin/batchTrash"), "there was nothing to replace")
	})

	t.Run("the move fails", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		s.moveFailures = 1
		_, err := move(t, f, "dst/renamed.txt")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "can't move now")
		// The source is given its name back and is where it was
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + src.FileID + " -> src.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, []string{"dst", "src.txt"}, s.names(rootID))
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"))
		assert.Empty(t, s.names(dstDir.FileID))
	})

	t.Run("renaming into place fails after the move", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		s.nameFailures["renamed.txt"] = 1
		_, err := move(t, f, "dst/renamed.txt")
		require.Error(t, err)
		// The source is moved back to where it came from
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + src.FileID + " -> renamed.txt",
			"move",
			"rename " + src.FileID + " -> src.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, []string{"dst", "src.txt"}, s.names(rootID))
		assert.Empty(t, s.names(dstDir.FileID))
	})

	t.Run("over an existing file in another folder", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		// The service allows one file per name only: as the source
		// travels under a name of its own, that is no obstacle
		s.noDuplicates = true
		moved, err := move(t, f, "dst/src.txt")
		require.NoError(t, err)
		assert.Equal(t, "dst/src.txt", moved.Remote())
		// The old file keeps its name until the source is ready to take
		// it, and only then goes
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"rename " + src.FileID + " -> src.txt",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, src.FileID, s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, []string{"dst"}, s.names(rootID))
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID))
	})

	t.Run("the old file can't be moved out of the way", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		s.renameFailures[old.FileID] = 1
		_, err := move(t, f, "dst/src.txt")
		require.Error(t, err)
		// The source goes back to where it came from, under its own
		// name again; the old file is as it was
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + src.FileID + " -> src.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "src.txt"), "the old destination survives")
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"), "and the source is back")
		assert.Equal(t, []string{"dst", "src.txt"}, s.names(rootID))
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID))
	})

	t.Run("the move fails with a file in the way", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		s.moveFailures = 1
		_, err := move(t, f, "dst/src.txt")
		require.Error(t, err)
		// The source gets its name back; nothing else was touched
		assert.Equal(t, []string{
			"rename " + src.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"move",
			"rename " + src.FileID + " -> src.txt",
		}, tidy(s.mutations()))
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"))
		assert.Equal(t, []string{"dst", "src.txt"}, s.names(rootID))
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID))
	})

	t.Run("nothing to do", func(t *testing.T) {
		s, f, _, _ := newSetup(t)
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		moved, err := f.Move(ctx, obj, "src.txt")
		require.NoError(t, err)
		assert.Same(t, obj, moved)
		assert.Empty(t, s.mutations())
	})
}

// TestFindNewFile checks which new file is taken for a copy which the
// service may have stored under another name
func TestFindNewFile(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	older := s.addFile(rootID, "a(1).txt", []byte("sameSize"))
	newer := s.addFile(rootID, "a(2).txt", []byte("sameSize"))
	byName := s.addFile(rootID, "a.txt", []byte("sameSize"))
	older.UpdatedAt = "2024-05-06T07:08:09.123+08:00"
	newer.UpdatedAt = "2024-05-06T07:09:00.000+08:00"
	// Neither of these is a candidate: wrong size, or a folder
	small := s.addFile(rootID, "a(3).txt", []byte("small"))
	folder := s.addFolder(rootID, "a(4).txt")
	none := map[string]struct{}{}
	withoutByName := map[string]struct{}{byName.FileID: {}}
	everything := map[string]struct{}{}
	for _, file := range []*api.File{older, newer, byName, small} {
		everything[file.FileID] = struct{}{}
	}
	require.NotEqual(t, int64(8), small.Size)
	require.Zero(t, folder.Size)

	cases := []struct {
		name         string
		known        map[string]struct{}
		mayBeRenamed bool
		want         string
	}{
		{"by name", none, false, byName.FileID},
		{"by name, though another name was allowed", none, true, byName.FileID},
		{"the newest of the others", withoutByName, true, newer.FileID},
		{"not another name while the name was free", withoutByName, false, ""},
		{"nothing new", everything, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			file, err := f.findNewFile(ctx, rootID, "a.txt", 8, c.known, c.mayBeRenamed)
			require.NoError(t, err)
			if c.want == "" {
				assert.Nil(t, file, "nothing to go by yet")
				return
			}
			require.NotNil(t, file)
			assert.Equal(t, c.want, file.FileID)
		})
	}
}

// TestDirMove checks the requests which move a folder
func TestDirMove(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	parent := s.addFolder(rootID, "parent")
	folder := s.addFolder(rootID, "folder")
	_ = s.addFile(folder.FileID, "inside.txt", []byte("x"))
	require.NoError(t, f.Mkdir(ctx, "parent"))

	err := f.DirMove(ctx, f, "folder", "parent/renamed")
	require.NoError(t, err)
	updates := s.callsTo("/cloud/file/update")
	require.Len(t, updates, 1)
	var update api.UpdateFileRequest
	require.NoError(t, json.Unmarshal(updates[0].body, &update))
	assert.Equal(t, api.UpdateFileRequest{FileID: folder.FileID, Name: "renamed"}, update)
	moves := s.callsTo("/cloud/file/batchMove")
	require.Len(t, moves, 1)
	var move api.BatchRequest
	require.NoError(t, json.Unmarshal(moves[0].body, &move))
	assert.Equal(t, api.BatchRequest{FileIDs: []string{folder.FileID}, ToParentFileID: parent.FileID}, move)

	// The cache follows the folder
	entries, err := f.List(ctx, "parent/renamed")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "parent/renamed/inside.txt", entries[0].Remote())

	// An existing destination is reported
	_ = s.addFolder(rootID, "other")
	err = f.DirMove(ctx, f, "parent/renamed", "other")
	assert.ErrorIs(t, err, fs.ErrorDirExists)
}

// TestCopy checks server side copies are found and named afterwards,
// and that a file which is replaced by a copy is only deleted once the
// copy is in place
func TestCopy(t *testing.T) {
	ctx := testContext(t)
	// A source file and, next to it, a folder to copy it to
	newSetup := func(t *testing.T) (*fakeService, *Fs, *api.File, *api.File) {
		s := newFakeService(t)
		f, _ := s.newFs(t, nil)
		src := s.addFile(rootID, "src.txt", []byte("contents"))
		dstDir := s.addFolder(rootID, "dst")
		return s, f, src, dstDir
	}
	copyIt := func(t *testing.T, f *Fs, remote string) (fs.Object, error) {
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		return f.Copy(ctx, obj, remote)
	}

	t.Run("into another folder", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		copied, err := copyIt(t, f, "dst/src.txt")
		require.NoError(t, err)
		assert.Equal(t, "dst/src.txt", copied.Remote())
		assert.Equal(t, int64(8), copied.Size())
		assert.NotEqual(t, src.FileID, objectID(copied))
		assert.Equal(t, []string{"copy"}, s.mutations())
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, "contents", mustRead(copied, t))
		// The source is still there
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"))
	})

	t.Run("with a new name", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		// A file with the name the copy lands under
		other := s.addFile(dstDir.FileID, "src.txt", []byte("other"))
		copied, err := copyIt(t, f, "dst/new name.txt")
		require.NoError(t, err)
		assert.Equal(t, "new name.txt", path.Base(copied.Remote()))
		assert.Equal(t, []string{"copy", "rename " + objectID(copied) + " -> new name.txt"}, s.mutations())
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "new name.txt"))
		assert.Equal(t, other.FileID, s.namedFile(dstDir.FileID, "src.txt"), "the file in the way is left alone")
	})

	t.Run("replaces existing destination", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		copied, err := copyIt(t, f, "dst/src.txt")
		require.NoError(t, err)
		// The copy is there first, then the old file goes out of its way
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID))
		assert.Equal(t, "contents", mustRead(copied, t))
	})

	t.Run("replaces existing destination under another name", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "renamed.txt", []byte("old"))
		copied, err := copyIt(t, f, "dst/renamed.txt")
		require.NoError(t, err)
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> renamed.txt.XXXXXXXX.rclonetmp",
			"rename " + objectID(copied) + " -> renamed.txt",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "renamed.txt"))
		assert.Equal(t, []string{"renamed.txt"}, s.names(dstDir.FileID))
	})

	t.Run("the copy fails", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		s.copyFailures = 1
		_, err := copyIt(t, f, "dst/src.txt")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "can't copy now")
		assert.Equal(t, []string{"copy"}, s.mutations(), "nothing else was touched")
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "src.txt"), "the old destination survives")
	})

	t.Run("the service allows one file per name only", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		// A copy arrives under the name of its source, next to the file
		// it is going to replace: that needs the service to accept two
		// files of one name for a moment
		s.noDuplicates = true
		_, err := copyIt(t, f, "dst/src.txt")
		require.Error(t, err)
		assert.Contains(t, err.Error(), "that name is in the folder already")
		assert.Equal(t, []string{"copy"}, s.mutations(), "nothing else was touched")
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "src.txt"), "the old destination survives")
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID))
	})

	// The service may store a copy under another name, as it does with
	// an upload, when the name is taken: the copy is found by its size
	// then and gets the name it was asked for
	t.Run("the service stores the copy under another name", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		s.autoRenameCopies = true
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		copied, err := copyIt(t, f, "dst/src.txt")
		require.NoError(t, err)
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"rename " + objectID(copied) + " -> src.txt",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, []string{"src.txt"}, s.names(dstDir.FileID), "nothing is left behind")
		assert.Equal(t, "contents", mustRead(copied, t))
	})

	t.Run("the service stores the copy under another name next to a file of that name", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		s.autoRenameCopies = true
		// A file with the name and the size of the source, which has
		// nothing to do with the copy
		other := s.addFile(dstDir.FileID, "src.txt", []byte("sameSize"))
		copied, err := copyIt(t, f, "dst/renamed.txt")
		require.NoError(t, err)
		assert.Equal(t, []string{"copy", "rename " + objectID(copied) + " -> renamed.txt"}, s.mutations())
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "renamed.txt"))
		assert.Equal(t, "contents", mustRead(copied, t))
		assert.Equal(t, other.FileID, s.namedFile(dstDir.FileID, "src.txt"), "the file of the source's name is left alone")
		assert.Equal(t, []string{"renamed.txt", "src.txt"}, s.names(dstDir.FileID), "nothing is left behind")
	})

	t.Run("a copy stored under another name shows up late", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		s.autoRenameCopies = true
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		require.NoError(t, f.Mkdir(ctx, "dst"))
		// The next two listings don't show the entry made last: so the
		// look before the copy shows all but this file, and the first
		// look for the copy doesn't show the copy
		_ = s.addFile(dstDir.FileID, "zzz.txt", []byte("decoy"))
		s.listingLag = 2
		start := time.Now()
		copied, err := f.Copy(ctx, obj, "dst/src.txt")
		require.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(start), writeLagDelay, "the copy was waited for")
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"rename " + objectID(copied) + " -> src.txt",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.ElementsMatch(t, []string{"src.txt", "zzz.txt"}, s.names(dstDir.FileID), "nothing is left behind")
	})

	t.Run("a new file of the same size is not taken for the copy", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		require.NoError(t, f.Mkdir(ctx, "dst"))
		// A file of the size of the source which shows up just before
		// the copy is asked for. Nothing has the name of the source,
		// so the service has no reason to store the copy under another
		// name.
		late := s.addFile(dstDir.FileID, "late.txt", []byte("sameSize"))
		// The next two listings don't show the entry made last: so the
		// look before the copy doesn't show that file, and the first
		// look for the copy shows it, as a new file, but not the copy
		s.listingLag = 2
		start := time.Now()
		copied, err := f.Copy(ctx, obj, "dst/src.txt")
		require.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(start), writeLagDelay, "the copy was waited for rather than the other file taken for it")
		assert.Equal(t, []string{"copy"}, s.mutations())
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.Equal(t, "contents", mustRead(copied, t))
		assert.Equal(t, late.FileID, s.namedFile(dstDir.FileID, "late.txt"), "the other new file is left alone")
	})

	t.Run("copies of files of one size into one folder take turns", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		s.autoRenameCopies = true
		// A second source of the size of the first, and an old file in
		// the way of each
		s.addFile(rootID, "other.txt", []byte("sameSize"))
		s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		s.addFile(dstDir.FileID, "other.txt", []byte("old"))
		var objects []fs.Object
		for _, name := range []string{"src.txt", "other.txt"} {
			obj, err := f.NewObject(ctx, name)
			require.NoError(t, err)
			objects = append(objects, obj)
		}
		errs := make([]error, len(objects))
		var wg sync.WaitGroup
		for i, obj := range objects {
			wg.Add(1)
			go func(i int, obj fs.Object) {
				defer wg.Done()
				_, errs[i] = f.Copy(ctx, obj, "dst/"+obj.Remote())
			}(i, obj)
		}
		wg.Wait()
		for i, err := range errs {
			assert.NoError(t, err, objects[i].Remote())
		}
		// Each name has what its source has
		s.mu.Lock()
		for name, want := range map[string]string{"src.txt": "contents", "other.txt": "sameSize"} {
			file := s.fileNamedLocked(dstDir.FileID, name)
			require.NotNil(t, file, name)
			assert.Equal(t, want, string(s.contents[file.FileID]), name)
		}
		s.mu.Unlock()
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"), "the sources are still there")
		assert.ElementsMatch(t, []string{"other.txt", "src.txt"}, s.names(dstDir.FileID), "nothing is left behind")
	})

	t.Run("the old file can't be moved out of the way", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "renamed.txt", []byte("old"))
		s.renameFailures[old.FileID] = 1
		_, err := copyIt(t, f, "dst/renamed.txt")
		require.Error(t, err)
		// The old file is as it was, and the copy, which is one too
		// many now, is removed
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> renamed.txt.XXXXXXXX.rclonetmp",
			"trash file4",
		}, tidy(s.mutations()))
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "renamed.txt"), "the old destination survives")
		assert.Equal(t, []string{"renamed.txt"}, s.names(dstDir.FileID))
	})

	t.Run("the old file can't be deleted", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		s.trashFailures = 1
		copied, err := copyIt(t, f, "dst/src.txt")
		// The copy is in place, which is what was asked for. The old
		// file is left under another name, which is in the log.
		require.NoError(t, err)
		assert.Equal(t, objectID(copied), s.namedFile(dstDir.FileID, "src.txt"))
		assert.ElementsMatch(t, []string{"src.txt", "src.txt.XXXXXXXX.rclonetmp"}, tidy(s.names(dstDir.FileID)))
		s.mu.Lock()
		left, _ := s.findFileLocked(old.FileID)
		s.mu.Unlock()
		require.NotNil(t, left, "the old file survives, under its other name")
	})

	t.Run("the copy can't be renamed into place", func(t *testing.T) {
		s, f, _, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "renamed.txt", []byte("old"))
		s.nameFailures["renamed.txt"] = 1
		_, err := copyIt(t, f, "dst/renamed.txt")
		require.Error(t, err)
		// The old file gets its name back, and the copy is removed
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> renamed.txt.XXXXXXXX.rclonetmp",
			"rename file4 -> renamed.txt",
			"rename " + old.FileID + " -> renamed.txt",
			"trash file4",
		}, tidy(s.mutations()))
		assert.Equal(t, old.FileID, s.namedFile(dstDir.FileID, "renamed.txt"), "the old destination survives")
		assert.Equal(t, []string{"renamed.txt"}, s.names(dstDir.FileID))
	})

	t.Run("the copy takes a moment to show up", func(t *testing.T) {
		s, f, src, dstDir := newSetup(t)
		old := s.addFile(dstDir.FileID, "src.txt", []byte("old"))
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		require.NoError(t, f.Mkdir(ctx, "dst"))
		// The look at the folder before the copy, and the first look
		// for the copy, don't show the entry made last
		s.listingLag = 2
		lists := len(s.callsTo("/cloud/file/list"))
		start := time.Now()
		copied, err := f.Copy(ctx, obj, "dst/src.txt")
		require.NoError(t, err)
		assert.GreaterOrEqual(t, time.Since(start), writeLagDelay)
		assert.Len(t, s.callsTo("/cloud/file/list"), lists+4, "the folder is looked at once before the copy, twice for the copy, and once for the old file")
		assert.Equal(t, []string{
			"copy",
			"rename " + old.FileID + " -> src.txt.XXXXXXXX.rclonetmp",
			"trash " + old.FileID,
		}, tidy(s.mutations()))
		assert.NotEqual(t, old.FileID, objectID(copied))
		assert.Equal(t, src.FileID, s.namedFile(rootID, "src.txt"))
	})

	t.Run("same name", func(t *testing.T) {
		s, f, _, _ := newSetup(t)
		obj, err := f.NewObject(ctx, "src.txt")
		require.NoError(t, err)
		_, err = f.Copy(ctx, obj, "src.txt")
		require.Error(t, err)
		assert.Empty(t, s.mutations())
	})
}

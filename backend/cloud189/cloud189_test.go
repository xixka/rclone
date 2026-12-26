package cloud189

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rclone/rclone/backend/cloud189/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fstest/fstests"
	"github.com/rclone/rclone/lib/dircache"
	"github.com/rclone/rclone/lib/encoder"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/rest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestIntegration runs integration tests against a live Cloud189 remote named TestCloud189:.
func TestIntegration(t *testing.T) {
	fstests.Run(t, &fstests.Opt{
		RemoteName:               "TestCloud189:",
		NilObject:                (*Object)(nil),
		SkipBadWindowsCharacters: true,
		ChunkedUpload: fstests.ChunkedUploadConfig{
			MinChunkSize: minChunkSize,
			MaxChunkSize: maxChunkSize,
		},
	})
}

// SetUploadChunkSize changes the configured upload chunk size for integration tests.
func (f *Fs) SetUploadChunkSize(cs fs.SizeSuffix) (fs.SizeSuffix, error) {
	if cs < minChunkSize || cs > maxChunkSize {
		return f.opt.UploadChunkSize, fmt.Errorf("upload_chunk_size %v out of bounds [%v, %v]", cs, minChunkSize, maxChunkSize)
	}
	old := f.opt.UploadChunkSize
	f.opt.UploadChunkSize = cs
	return old, nil
}

var _ fstests.SetUploadChunkSizer = (*Fs)(nil)

// ------------------------------------------------------------
// Test helpers: AES-128-ECB decrypt, RSA decrypt, HMAC verify
// ------------------------------------------------------------

func generateTestRSAKeyPair(t *testing.T) (*rsa.PrivateKey, string) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pubPEM := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(der) + "\n-----END PUBLIC KEY-----"
	return priv, pubPEM
}

func decryptTestRSA(t *testing.T, priv *rsa.PrivateKey, prefixedHex, expectedPrefix string) string {
	t.Helper()
	require.True(t, strings.HasPrefix(prefixedHex, expectedPrefix), "missing prefix %q in %q", expectedPrefix, prefixedHex)
	cipherBytes, err := hex.DecodeString(strings.TrimPrefix(prefixedHex, expectedPrefix))
	require.NoError(t, err)
	plain, err := rsa.DecryptPKCS1v15(rand.Reader, priv, cipherBytes)
	require.NoError(t, err)
	return string(plain)
}

func decryptTestAES128ECB(t *testing.T, hexCipher, secret string) string {
	t.Helper()
	require.GreaterOrEqual(t, len(secret), 16)
	cipherBytes, err := hex.DecodeString(hexCipher)
	require.NoError(t, err)
	require.Zero(t, len(cipherBytes)%aes.BlockSize)

	block, err := aes.NewCipher([]byte(secret[:16]))
	require.NoError(t, err)
	plain := make([]byte, len(cipherBytes))
	for off := 0; off < len(cipherBytes); off += aes.BlockSize {
		block.Decrypt(plain[off:off+aes.BlockSize], cipherBytes[off:off+aes.BlockSize])
	}
	padLen := int(plain[len(plain)-1])
	require.Greater(t, padLen, 0)
	require.LessOrEqual(t, padLen, aes.BlockSize)
	return string(plain[:len(plain)-padLen])
}

func parseEncryptedParamsMap(t *testing.T, encoded, secret string) map[string]string {
	t.Helper()
	plain := decryptTestAES128ECB(t, encoded, secret)
	out := make(map[string]string)
	for _, part := range strings.Split(plain, "&") {
		k, v, ok := strings.Cut(part, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func verifyTestHMACSignature(t *testing.T, r *http.Request, secret, sessionKey, encryptedParams string) {
	t.Helper()
	dateHdr := r.Header.Get("Date")
	sigHdr := r.Header.Get("Signature")
	require.NotEmpty(t, dateHdr, "missing Date header")
	require.NotEmpty(t, sigHdr, "missing Signature header")
	require.Equal(t, sessionKey, r.Header.Get("SessionKey"))
	require.NotEmpty(t, r.Header.Get("X-Request-ID"))

	wantSig, err := signHMACSHA1(secret, sessionKey, r.Method, r.URL.String(), dateHdr, encryptedParams)
	require.NoError(t, err)
	mac := hmac.New(sha1.New, []byte(secret))
	assert.Equal(t, wantSig, sigHdr)
	_ = mac
}

// mockCloud189Server provides an in-memory Cloud189 protocol server for unit tests.
type mockCloud189Server struct {
	t      *testing.T
	server *httptest.Server

	mu            sync.Mutex
	rsaPriv       *rsa.PrivateKey
	rsaPubPEM     string
	rsaPrefix     string
	sessionKey    string
	sessionSecret string
	accessToken   string
	refreshToken  string
	deviceID      string

	// Modes to inject auth behaviors
	loginMode         string // "redirect" (default) or "page"
	needCaptcha       bool
	captchaCode       string
	captchaPNG        []byte
	needSecondAuth    bool
	secondAuthMobile  string
	secondAuthSMSCode string
	smsSentCount      int
	loginCount        int
	refreshSessCount  int
	refreshTokenCount int
	refreshTokenFail  bool
	refreshSessFail   bool
	refreshSessCode   string

	// In-memory filesystem state (personal & family)
	personalFolders map[string][]api.Folder
	personalFiles   map[string][]api.File
	familyFolders   map[string][]api.Folder
	familyFiles     map[string][]api.File
	familyList      []api.FamilyInfo

	// Quota
	personalQuota api.CapacityQuota
	familyQuota   api.CapacityQuota

	// Upload state
	nextID          atomic.Int64
	uploads         map[string]*mockUploadSession
	rapidCreateHit  bool
	rapidCreateMD5s map[string]bool // MD5s that trigger FileDataExists=1 on createUploadFile
	multiExistMD5s  map[string]bool // MD5s that trigger FileDataExists=1 on initMultiUpload
	putCount        int
	lastCommitFile  map[string]any
	lastCommitSlice map[string]any

	// Batch tasks
	batchTasks         map[string]*mockBatchTask
	batchConflictOnce  map[string]bool
	lastConflictDeal   map[string]int
	batchFailNext      bool
	lastRenameMethod   string
	lastClearRecycle   int
	lastTargetFileName string
	downloadRedirectOK bool

	// Rapid-upload commit inspection
	lastRapidCommitMethod  string
	lastRapidCommitQuery   url.Values
	lastRapidCommitHeaders http.Header
	lastRapidCommitForm    url.Values

	// Recorded User-Agent headers by request category ("auth", "api", "upload", "download")
	seenUserAgents map[string][]string
}

type mockUploadSession struct {
	fileID      string
	parentID    string
	fileName    string
	fileSize    int64
	sliceSize   int64
	isFamily    bool
	initFileMD5 string
	parts       map[int][]byte
	partInfo    map[int]string
}

type mockBatchTask struct {
	taskType       string
	targetFolderID string
	tasks          []api.BatchTaskInfo
	isFamily       bool
	checks         int
	conflictSent   bool
	done           bool
}

func newMockCloud189Server(t *testing.T) *mockCloud189Server {
	t.Helper()
	priv, pubPEM := generateTestRSAKeyPair(t)
	m := &mockCloud189Server{
		t:                 t,
		rsaPriv:           priv,
		rsaPubPEM:         pubPEM,
		rsaPrefix:         "{NRP}",
		sessionKey:        "sess-key-initial-001",
		sessionSecret:     "0123456789abcdef0123456789abcdef",
		accessToken:       "access-token-001",
		refreshToken:      "refresh-token-001",
		loginMode:         "redirect",
		captchaCode:       "ABCD",
		captchaPNG:        append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{0x42}, 64)...),
		secondAuthMobile:  "138****8000",
		secondAuthSMSCode: "654321",
		personalFolders:   map[string][]api.Folder{},
		personalFiles:     map[string][]api.File{},
		familyFolders:     map[string][]api.Folder{},
		familyFiles:       map[string][]api.File{},
		personalQuota:     api.CapacityQuota{TotalSize: int64(1024 * fs.Gibi), UsedSize: int64(100 * fs.Mebi), FreeSize: int64(1024*fs.Gibi - 100*fs.Mebi)},
		familyQuota:       api.CapacityQuota{TotalSize: int64(2048 * fs.Gibi), UsedSize: int64(200 * fs.Mebi), FreeSize: int64(2048*fs.Gibi - 200*fs.Mebi)},
		uploads:           map[string]*mockUploadSession{},
		rapidCreateMD5s:   map[string]bool{},
		multiExistMD5s:    map[string]bool{},
		batchTasks:        map[string]*mockBatchTask{},
		batchConflictOnce: map[string]bool{},
		lastConflictDeal:  map[string]int{},
		lastCommitFile:    map[string]any{},
		lastCommitSlice:   map[string]any{},
		seenUserAgents:    map[string][]string{},
	}
	m.server = httptest.NewServer(http.HandlerFunc(m.serveHTTP))
	t.Cleanup(m.server.Close)
	return m
}

func (m *mockCloud189Server) endpoints() endpoints {
	return endpoints{
		webURL:    m.server.URL + "/web",
		authURL:   m.server.URL + "/auth",
		apiURL:    m.server.URL + "/api",
		uploadURL: m.server.URL + "/upload",
		returnURL: m.server.URL + "/return",
	}
}

func (m *mockCloud189Server) nextIDStr() string {
	return strconv.FormatInt(10000+m.nextID.Add(1), 10)
}

func (m *mockCloud189Server) writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	_ = json.NewEncoder(w).Encode(v)
}

func (m *mockCloud189Server) recordUserAgent(category, ua string) {
	m.mu.Lock()
	m.seenUserAgents[category] = append(m.seenUserAgents[category], ua)
	m.mu.Unlock()
}

func (m *mockCloud189Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case strings.Contains(p, "/api/logbox/") || strings.HasSuffix(p, "unifyLoginForPC.action") || strings.HasSuffix(p, "refreshToken.do"):
		m.recordUserAgent("auth", r.Header.Get("User-Agent"))
	case strings.HasPrefix(p, "/put-part/"):
		m.recordUserAgent("upload", r.Header.Get("User-Agent"))
	case strings.HasPrefix(p, "/dl-redirect/"), strings.HasPrefix(p, "/dl-content/"):
		m.recordUserAgent("download", r.Header.Get("User-Agent"))
	default:
		m.recordUserAgent("api", r.Header.Get("User-Agent"))
	}
	switch {
	case strings.HasSuffix(p, "api/portal/unifyLoginForPC.action"):
		m.handleUnifyLogin(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/appConf.do"):
		m.handleAppConf(w, r)
	case strings.HasSuffix(p, "api/logbox/config/encryptConf.do"):
		m.handleEncryptConf(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/needcaptcha.do"):
		m.handleNeedCaptcha(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/picCaptcha.do"):
		m.handlePicCaptcha(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/loginSubmit.do"):
		m.handleLoginSubmit(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/sendSmsCodeForSecondAuth.do"):
		m.handleSendSecondAuthSMS(w, r)
	case strings.HasSuffix(p, "api/logbox/oauth2/submitForSecondAuth.do"):
		m.handleSubmitSecondAuthSMS(w, r)
	case strings.HasSuffix(p, "api/oauth2/refreshToken.do"):
		m.handleRefreshToken(w, r)
	case strings.HasSuffix(p, "/auth/login.html"):
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, "<html><body>login</body></html>")
	case strings.HasSuffix(p, "/getSessionForPC.action"):
		m.handleGetSession(w, r)
	case strings.HasSuffix(p, "/keepUserSession.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.writeJSON(w, map[string]any{"res_code": 0})
		})
	case strings.HasSuffix(p, "/getUserInfo.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.writeJSON(w, api.UserInfoResponse{
				ResCode:   "0",
				LoginName: "tester@189.cn",
				UserID:    "u-42",
				Nickname:  "Tester",
			})
		})
	case strings.HasSuffix(p, "/portal/getUserSizeInfo.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.mu.Lock()
			pq := m.personalQuota
			fq := m.familyQuota
			m.mu.Unlock()
			m.writeJSON(w, map[string]any{
				"res_code":           0,
				"res_message":        "ok",
				"cloudCapacityInfo":  pq,
				"familyCapacityInfo": fq,
			})
		})
	case strings.HasSuffix(p, "/family/manage/getFamilyList.action"):
		m.handleSigned(w, r, true, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.mu.Lock()
			list := m.familyList
			m.mu.Unlock()
			m.writeJSON(w, api.FamilyInfoListResponse{FamilyInfoResp: list})
		})
	case strings.HasSuffix(p, "/listFiles.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleListFiles(w, r, isFam)
		})
	case strings.HasSuffix(p, "/createFolder.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleCreateFolder(w, r, isFam)
		})
	case strings.HasSuffix(p, "/renameFile.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleRename(w, r, isFam, false)
		})
	case strings.HasSuffix(p, "/renameFolder.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleRename(w, r, isFam, true)
		})
	case strings.HasSuffix(p, "/getFileDownloadUrl.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleGetDownloadURL(w, r, isFam)
		})
	case strings.HasPrefix(p, "/dl-redirect/"):
		m.handleDownloadRedirect(w, r)
	case strings.HasPrefix(p, "/dl-content/"):
		m.handleDownloadContent(w, r)
	case strings.HasSuffix(p, "/createUploadFile.action"), strings.HasSuffix(p, "/createFamilyFile.action"):
		isFam := strings.Contains(p, "/family/file/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleCreateUploadFile(w, r, isFam)
		})
	case strings.HasSuffix(p, "/rapidCommit.action"):
		isFam := r.Header.Get("FamilyId") != ""
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			_ = r.ParseForm()
			m.mu.Lock()
			m.lastRapidCommitMethod = r.Method
			m.lastRapidCommitQuery = r.URL.Query()
			m.lastRapidCommitHeaders = r.Header.Clone()
			m.lastRapidCommitForm = r.PostForm
			m.mu.Unlock()

			sz, _ := strconv.ParseInt(r.URL.Query().Get("size"), 10, 64)
			w.Header().Set("Content-Type", "application/xml")
			_, _ = fmt.Fprintf(w, `<file><id>%s</id><name>%s</name><size>%d</size><md5>%s</md5><createDate>2026-01-02 03:04:05</createDate></file>`,
				m.nextIDStr(), "rapid.bin", sz, strings.ToLower(r.URL.Query().Get("md5")))
		})
	case strings.HasSuffix(p, "/batch/createBatchTask.action"):
		isFam := r.FormValue("familyId") != ""
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleCreateBatchTask(w, r, isFam)
		})
	case strings.HasSuffix(p, "/batch/checkBatchTask.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleCheckBatchTask(w, r)
		})
	case strings.HasSuffix(p, "/batch/getConflictTaskInfo.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleGetConflictTaskInfo(w, r)
		})
	case strings.HasSuffix(p, "/batch/manageBatchTask.action"):
		m.handleSigned(w, r, false, func(w http.ResponseWriter, r *http.Request, _ map[string]string) {
			m.handleManageBatchTask(w, r)
		})
	case strings.HasSuffix(p, "/initMultiUpload"):
		isFam := strings.Contains(p, "/family/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, params map[string]string) {
			m.handleInitMultiUpload(w, r, isFam, params)
		})
	case strings.HasSuffix(p, "/getMultiUploadUrls"):
		isFam := strings.Contains(p, "/family/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, params map[string]string) {
			m.handleGetMultiUploadURLs(w, r, isFam, params)
		})
	case strings.HasSuffix(p, "/commitMultiUploadFile"):
		isFam := strings.Contains(p, "/family/")
		m.handleSigned(w, r, isFam, func(w http.ResponseWriter, r *http.Request, params map[string]string) {
			m.handleCommitMultiUpload(w, r, isFam, params)
		})
	case strings.HasPrefix(p, "/put-part/"):
		m.handlePutPart(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (m *mockCloud189Server) handleSigned(w http.ResponseWriter, r *http.Request, isFamily bool, next func(http.ResponseWriter, *http.Request, map[string]string)) {
	m.mu.Lock()
	sessKey := m.sessionKey
	sessSecret := m.sessionSecret
	m.mu.Unlock()

	encParams := r.URL.Query().Get("params")
	verifyTestHMACSignature(m.t, r, sessSecret, sessKey, encParams)

	var params map[string]string
	if encParams != "" {
		params = parseEncryptedParamsMap(m.t, encParams, sessSecret)
	}
	next(w, r, params)
}

func (m *mockCloud189Server) handleUnifyLogin(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	mode := m.loginMode
	m.mu.Unlock()

	if mode == "page" {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, `<html><script>
			var lt = "lt-page-1";
			var reqId = "req-page-1";
			var paramId = "param-page-1";
		</script><input name='captchaToken' value='cap-tok-1'></html>`)
		return
	}
	redir := m.server.URL + "/auth/login.html?" + url.Values{
		"appId": {appID},
		"lt":    {"lt-redir-1"},
		"reqId": {"req-redir-1"},
	}.Encode()
	http.Redirect(w, r, redir, http.StatusFound)
}

func (m *mockCloud189Server) handleAppConf(w http.ResponseWriter, r *http.Request) {
	assert.Equal(m.t, "lt-redir-1", r.Header.Get("lt"))
	assert.Equal(m.t, "req-redir-1", r.Header.Get("REQID"))
	assert.NotEmpty(m.t, r.Header.Get("user-finger"))
	assert.NotEmpty(m.t, r.Header.Get("Referer"))
	m.writeJSON(w, map[string]any{
		"result": "0",
		"msg":    "ok",
		"data":   map[string]string{"paramId": "param-redir-1"},
	})
}

func (m *mockCloud189Server) handleEncryptConf(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	pub := m.rsaPubPEM
	pre := m.rsaPrefix
	m.mu.Unlock()
	m.writeJSON(w, map[string]any{
		"result": 0,
		"data": map[string]string{
			"pubKey": pub,
			"pre":    pre,
		},
	})
}

func (m *mockCloud189Server) handleNeedCaptcha(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	need := m.needCaptcha
	m.mu.Unlock()
	if need {
		_, _ = io.WriteString(w, "1")
	} else {
		_, _ = io.WriteString(w, "0")
	}
}

func (m *mockCloud189Server) handlePicCaptcha(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	img := m.captchaPNG
	m.mu.Unlock()
	w.Header().Set("Content-Type", "image/png")
	_, _ = w.Write(img)
}

func (m *mockCloud189Server) handleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	m.mu.Lock()
	m.loginCount++
	needSecond := m.needSecondAuth
	mobile := m.secondAuthMobile
	wantCaptcha := m.needCaptcha
	wantCode := m.captchaCode
	devID := m.deviceID
	m.mu.Unlock()

	user := decryptTestRSA(m.t, m.rsaPriv, r.FormValue("userName"), m.rsaPrefix)
	pass := decryptTestRSA(m.t, m.rsaPriv, r.FormValue("password"), m.rsaPrefix)
	assert.Equal(m.t, "13800138000", user)
	assert.Equal(m.t, "secret-pass", pass)
	assert.Equal(m.t, appID, r.FormValue("appKey"))
	assert.Equal(m.t, clientTypePCLogin, r.FormValue("clientType"))

	if wantCaptcha && r.FormValue("validateCode") != wantCode {
		m.writeJSON(w, api.LoginResponse{Result: -2, Msg: "invalid captcha"})
		return
	}

	if needSecond {
		m.writeJSON(w, api.LoginResponse{Result: resultSecondDeviceAuth, Msg: "second auth", Mobile: mobile})
		return
	}

	if devID == "" {
		devID = "DEV-COOKIE-999"
		m.mu.Lock()
		m.deviceID = devID
		m.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: deviceIDCookieName, Value: devID, Path: "/"})

	m.writeJSON(w, api.LoginResponse{
		Result: 0,
		Msg:    "success",
		ToURL:  "https://cloud.189.cn/redirect?ticket=TKT-LOGIN-1",
	})
}

func (m *mockCloud189Server) handleSendSecondAuthSMS(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	m.mu.Lock()
	m.smsSentCount++
	m.mu.Unlock()
	m.writeJSON(w, api.LoginResponse{Result: 0, Msg: "sent"})
}

func (m *mockCloud189Server) handleSubmitSecondAuthSMS(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	m.mu.Lock()
	wantSMS := m.secondAuthSMSCode
	m.mu.Unlock()

	epd := r.FormValue("epd")
	gotSMS := decryptTestRSA(m.t, m.rsaPriv, epd, m.rsaPrefix)
	if gotSMS != wantSMS {
		m.writeJSON(w, api.LoginResponse{Result: -1, Msg: "bad sms code"})
		return
	}

	http.SetCookie(w, &http.Cookie{Name: deviceIDCookieName, Value: "DEV-SMS-777", Path: "/"})
	m.mu.Lock()
	m.deviceID = "DEV-SMS-777"
	m.mu.Unlock()

	m.writeJSON(w, api.LoginResponse{
		Result: 0,
		Msg:    "verified",
		ToURL:  "https://cloud.189.cn/redirect?ticket=TKT-SMS-1",
	})
}

func (m *mockCloud189Server) handleRefreshToken(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	m.mu.Lock()
	m.refreshTokenCount++
	fail := m.refreshTokenFail
	m.accessToken = "access-token-refreshed-" + strconv.Itoa(m.refreshTokenCount)
	m.refreshToken = "refresh-token-refreshed-" + strconv.Itoa(m.refreshTokenCount)
	at := m.accessToken
	rt := m.refreshToken
	m.mu.Unlock()

	if fail {
		m.writeJSON(w, api.RefreshTokenResponse{Result: -1, Msg: "refresh token expired"})
		return
	}
	m.writeJSON(w, api.RefreshTokenResponse{
		AccessToken:  at,
		RefreshToken: rt,
		ExpiresIn:    3600,
		Result:       0,
	})
}

func (m *mockCloud189Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	if r.Method == http.MethodGet {
		m.refreshSessCount++
		fail := m.refreshSessFail
		failCode := m.refreshSessCode
		if fail {
			m.refreshSessFail = false
			m.mu.Unlock()
			if failCode == "" {
				failCode = errorCodeInvalidToken
			}
			m.writeJSON(w, map[string]any{"res_code": failCode, "res_message": "token invalid"})
			return
		}
		m.sessionKey = "sess-key-" + strconv.Itoa(m.refreshSessCount+1)
		m.sessionSecret = fmt.Sprintf("fedcba9876543210fedcba987654%04d", m.refreshSessCount)
	} else {
		if r.URL.Query().Get("redirectURL") == "" {
			m.mu.Unlock()
			m.writeJSON(w, map[string]any{"res_code": -1, "res_message": "missing redirectURL"})
			return
		}
	}
	resp := api.AppSessionResponse{
		UserSessionResponse: api.UserSessionResponse{
			ResCode:             "0",
			LoginName:           "tester@189.cn",
			KeepAlive:           300,
			SessionKey:          m.sessionKey,
			SessionSecret:       m.sessionSecret,
			FamilySessionKey:    m.sessionKey,
			FamilySessionSecret: m.sessionSecret,
		},
		AccessToken:  m.accessToken,
		RefreshToken: m.refreshToken,
	}
	m.mu.Unlock()
	m.writeJSON(w, resp)
}

func (m *mockCloud189Server) handleListFiles(w http.ResponseWriter, r *http.Request, isFamily bool) {
	q := r.URL.Query()
	folderID := q.Get("folderId")
	pageNum, _ := strconv.Atoi(q.Get("pageNum"))
	pageSize, _ := strconv.Atoi(q.Get("pageSize"))
	if pageNum < 1 {
		pageNum = 1
	}
	if pageSize < 1 {
		pageSize = 1000
	}

	m.mu.Lock()
	var allFolders []api.Folder
	var allFiles []api.File
	if isFamily {
		assert.Equal(m.t, "1", q.Get("orderBy"))
		allFolders = append([]api.Folder(nil), m.familyFolders[folderID]...)
		allFiles = append([]api.File(nil), m.familyFiles[folderID]...)
	} else {
		allFolders = append([]api.Folder(nil), m.personalFolders[folderID]...)
		allFiles = append([]api.File(nil), m.personalFiles[folderID]...)
	}
	m.mu.Unlock()

	combinedFolders := allFolders
	combinedFiles := allFiles
	// Paginate over folders then files.
	total := len(combinedFolders) + len(combinedFiles)
	start := (pageNum - 1) * pageSize
	end := min(start+pageSize, total)

	var out api.ListFilesResponse
	if start >= total {
		out.FileListAO.Count = 0
		m.writeJSON(w, out)
		return
	}
	for idx := start; idx < end; idx++ {
		if idx < len(combinedFolders) {
			out.FileListAO.FolderList = append(out.FileListAO.FolderList, combinedFolders[idx])
		} else {
			out.FileListAO.FileList = append(out.FileListAO.FileList, combinedFiles[idx-len(combinedFolders)])
		}
	}
	out.FileListAO.Count = len(out.FileListAO.FolderList) + len(out.FileListAO.FileList)
	m.writeJSON(w, out)
}

func (m *mockCloud189Server) handleCreateFolder(w http.ResponseWriter, r *http.Request, isFamily bool) {
	q := r.URL.Query()
	parentID := q.Get("parentFolderId")
	if isFamily {
		parentID = q.Get("parentId")
	}
	name := q.Get("folderName")

	m.mu.Lock()
	foldersMap := m.personalFolders
	if isFamily {
		foldersMap = m.familyFolders
	}
	for _, existing := range foldersMap[parentID] {
		if existing.Name == name {
			m.mu.Unlock()
			m.writeJSON(w, map[string]any{"res_code": "FileAlreadyExists", "res_message": "already exists"})
			return
		}
	}
	id := m.nextIDStr()
	now := api.Time(time.Date(2026, 3, 15, 10, 0, 0, 0, time.UTC))
	folder := api.Folder{
		ID:         api.FlexString(id),
		ParentID:   api.FlexString(parentID),
		Name:       name,
		LastOpTime: now,
		CreateDate: now,
	}
	foldersMap[parentID] = append(foldersMap[parentID], folder)
	m.mu.Unlock()
	m.writeJSON(w, folder)
}

func (m *mockCloud189Server) handleRename(w http.ResponseWriter, r *http.Request, isFamily, isFolder bool) {
	m.mu.Lock()
	m.lastRenameMethod = r.Method
	m.mu.Unlock()

	q := r.URL.Query()
	if isFolder {
		id := q.Get("folderId")
		newName := q.Get("destFolderName")
		m.writeJSON(w, api.RenameResponse{
			ResCode:    "0",
			ID:         api.FlexString(id),
			Name:       newName,
			LastOpTime: api.Time(time.Date(2026, 4, 1, 12, 0, 0, 0, time.UTC)),
		})
		return
	}
	id := q.Get("fileId")
	newName := q.Get("destFileName")

	m.mu.Lock()
	filesMap := m.personalFiles
	if isFamily {
		filesMap = m.familyFiles
	}
	var updated api.File
	var found bool
	for parentID, list := range filesMap {
		for i := range list {
			if list[i].ID.String() == id {
				if newName == "conflict.txt" {
					m.mu.Unlock()
					m.writeJSON(w, map[string]any{"res_code": "FileAlreadyExists", "res_message": "exists"})
					return
				}
				list[i].Name = newName
				updated = list[i]
				filesMap[parentID] = list
				found = true
				break
			}
		}
		if found {
			break
		}
	}
	m.mu.Unlock()
	if !found {
		m.writeJSON(w, map[string]any{"res_code": "FileNotFound", "res_message": "not found"})
		return
	}
	m.writeJSON(w, api.RenameResponse{
		ResCode:    "0",
		ID:         updated.ID,
		ParentID:   api.FlexString(updated.ID),
		Name:       updated.Name,
		Size:       updated.Size,
		MD5:        updated.Md5,
		CreateDate: updated.CreateDate,
		LastOpTime: updated.LastOpTime,
	})
}

func (m *mockCloud189Server) handleGetDownloadURL(w http.ResponseWriter, r *http.Request, isFamily bool) {
	fileID := r.URL.Query().Get("fileId")
	m.mu.Lock()
	filesMap := m.personalFiles
	if isFamily {
		filesMap = m.familyFiles
	}
	var found *api.File
	for _, list := range filesMap {
		for i := range list {
			if list[i].ID.String() == fileID {
				cp := list[i]
				found = &cp
				break
			}
		}
	}
	m.mu.Unlock()
	if found == nil {
		m.writeJSON(w, map[string]any{"res_code": "FileNotFound", "res_message": "not found"})
		return
	}
	// Return URL with &amp; entity to exercise unescaping.
	m.writeJSON(w, map[string]any{
		"fileDownloadUrl": fmt.Sprintf("%s/dl-redirect/%s?foo=1&amp;bar=2", m.server.URL, fileID),
	})
}

func (m *mockCloud189Server) handleDownloadRedirect(w http.ResponseWriter, r *http.Request) {
	fileID := strings.TrimPrefix(r.URL.Path, "/dl-redirect/")
	assert.Equal(m.t, "1", r.URL.Query().Get("foo"))
	assert.Equal(m.t, "2", r.URL.Query().Get("bar"))
	http.Redirect(w, r, m.server.URL+"/dl-content/"+fileID, http.StatusFound)
}

func (m *mockCloud189Server) handleDownloadContent(w http.ResponseWriter, r *http.Request) {
	fileID := strings.TrimPrefix(r.URL.Path, "/dl-content/")
	m.mu.Lock()
	var found *api.File
	for _, list := range m.personalFiles {
		for i := range list {
			if list[i].ID.String() == fileID {
				cp := list[i]
				found = &cp
				break
			}
		}
	}
	if found == nil {
		for _, list := range m.familyFiles {
			for i := range list {
				if list[i].ID.String() == fileID {
					cp := list[i]
					found = &cp
					break
				}
			}
		}
	}
	m.mu.Unlock()
	if found == nil {
		http.NotFound(w, r)
		return
	}
	data := bytes.Repeat([]byte("A"), int(found.Size))
	if found.Md5 != "" {
		// Reconstruct deterministic content if stored in uploads.
		if sum := fmt.Sprintf("%x", md5.Sum(data)); sum != strings.ToLower(found.Md5) {
			m.mu.Lock()
			for _, u := range m.uploads {
				if u.fileID == fileID {
					var buf bytes.Buffer
					for i := 1; i <= len(u.parts); i++ {
						buf.Write(u.parts[i])
					}
					data = buf.Bytes()
					break
				}
			}
			m.mu.Unlock()
		}
	}
	http.ServeContent(w, r, found.Name, found.LastOpTime.Time(), bytes.NewReader(data))
}

func (m *mockCloud189Server) handleCreateUploadFile(w http.ResponseWriter, r *http.Request, isFamily bool) {
	require.NoError(m.t, r.ParseForm())
	fileMD5 := strings.ToUpper(r.FormValue("md5"))
	if isFamily {
		fileMD5 = strings.ToUpper(r.URL.Query().Get("fileMd5"))
	}
	m.mu.Lock()
	exists := m.rapidCreateMD5s[fileMD5]
	m.mu.Unlock()

	if exists {
		sizeStr := r.FormValue("size")
		if isFamily {
			sizeStr = r.URL.Query().Get("fileSize")
		}
		m.writeJSON(w, api.CreateUploadFileResponse{
			UploadFileID:   api.FlexString(m.nextIDStr()),
			FileCommitURL:  fmt.Sprintf("%s/rapidCommit.action?md5=%s&size=%s", m.server.URL, fileMD5, sizeStr),
			FileDataExists: 1,
		})
		return
	}
	m.writeJSON(w, api.CreateUploadFileResponse{
		UploadFileID:   api.FlexString(m.nextIDStr()),
		FileUploadURL:  fmt.Sprintf("%s/old-put", m.server.URL),
		FileCommitURL:  fmt.Sprintf("%s/rapidCommit.action", m.server.URL),
		FileDataExists: 0,
	})
}

func (m *mockCloud189Server) handleInitMultiUpload(w http.ResponseWriter, r *http.Request, isFamily bool, params map[string]string) {
	fileSize, _ := strconv.ParseInt(params["fileSize"], 10, 64)
	sliceSize, _ := strconv.ParseInt(params["sliceSize"], 10, 64)
	fileMD5 := strings.ToUpper(params["fileMd5"])
	assert.True(m.t, params["lazyCheck"] == "1" || fileMD5 != "", "initMultiUpload must send either lazyCheck=1 or pre-computed fileMd5")

	exists := 0
	m.mu.Lock()
	if fileMD5 != "" && m.multiExistMD5s[fileMD5] {
		exists = 1
	}
	m.mu.Unlock()

	uploadID := m.nextIDStr()
	fileName, _ := url.QueryUnescape(params["fileName"])
	m.mu.Lock()
	m.uploads[uploadID] = &mockUploadSession{
		fileID:      uploadID,
		parentID:    params["parentFolderId"],
		fileName:    fileName,
		fileSize:    fileSize,
		sliceSize:   sliceSize,
		isFamily:    isFamily,
		initFileMD5: fileMD5,
		parts:       map[int][]byte{},
		partInfo:    map[int]string{},
	}
	m.mu.Unlock()

	m.writeJSON(w, map[string]any{
		"code": "SUCCESS",
		"data": map[string]any{
			"uploadType":     1,
			"uploadHost":     m.server.URL,
			"uploadFileId":   uploadID,
			"fileDataExists": exists,
		},
	})
}

func (m *mockCloud189Server) handleGetMultiUploadURLs(w http.ResponseWriter, r *http.Request, _ bool, params map[string]string) {
	uploadID := params["uploadFileId"]
	partInfoStr := params["partInfo"]
	urls := map[string]api.UploadURLData{}

	for _, entry := range strings.Split(partInfoStr, ",") {
		partStr, b64md5, ok := strings.Cut(entry, "-")
		if !ok {
			continue
		}
		partNum, err := strconv.Atoi(partStr)
		require.NoError(m.t, err)

		m.mu.Lock()
		if sess, exists := m.uploads[uploadID]; exists {
			sess.partInfo[partNum] = b64md5
		}
		m.mu.Unlock()

		urls["partNumber_"+partStr] = api.UploadURLData{
			RequestURL:    fmt.Sprintf("%s/put-part/%s/%d?existing=1", m.server.URL, uploadID, partNum),
			RequestHeader: fmt.Sprintf("X-Upload-Token=tok-%s-%d&Content-MD5=%s", uploadID, partNum, b64md5),
		}
	}
	m.writeJSON(w, api.UploadURLsResponse{
		Code:       "SUCCESS",
		UploadURLs: urls,
	})
}

func (m *mockCloud189Server) handlePutPart(w http.ResponseWriter, r *http.Request) {
	restPath := strings.TrimPrefix(r.URL.Path, "/put-part/")
	uploadID, partStr, ok := strings.Cut(restPath, "/")
	require.True(m.t, ok)
	partNum, err := strconv.Atoi(partStr)
	require.NoError(m.t, err)

	assert.Equal(m.t, "1", r.URL.Query().Get("existing"), "original query preserved")
	assert.Equal(m.t, clientTypePC, r.URL.Query().Get("clientType"), "clientSuffix added")
	assert.Equal(m.t, clientVersion, r.URL.Query().Get("version"))
	assert.Equal(m.t, channelID, r.URL.Query().Get("channelId"))

	data, err := io.ReadAll(r.Body)
	require.NoError(m.t, err)
	sum := md5.Sum(data)
	gotB64 := base64.StdEncoding.EncodeToString(sum[:])
	assert.Equal(m.t, fmt.Sprintf("tok-%s-%d", uploadID, partNum), r.Header.Get("X-Upload-Token"))
	assert.Equal(m.t, gotB64, r.Header.Get("Content-MD5"))

	m.mu.Lock()
	sess, exists := m.uploads[uploadID]
	require.True(m.t, exists)
	sess.parts[partNum] = data
	m.putCount++
	m.mu.Unlock()

	w.WriteHeader(http.StatusOK)
}

func (m *mockCloud189Server) handleCommitMultiUpload(w http.ResponseWriter, r *http.Request, isFamily bool, params map[string]string) {
	assert.Equal(m.t, "0", params["isLog"])
	assert.Equal(m.t, "3", params["opertype"])

	uploadID := params["uploadFileId"]
	fileMD5 := strings.ToUpper(params["fileMd5"])
	sliceMD5 := strings.ToUpper(params["sliceMd5"])

	m.mu.Lock()
	sess, exists := m.uploads[uploadID]
	require.True(m.t, exists)

	var wantFileMD5, wantSliceMD5 string
	if len(sess.parts) > 0 {
		var all bytes.Buffer
		partCount := uploadPartCount(sess.fileSize, sess.sliceSize)
		partHexes := make([]string, 0, partCount)
		for i := 1; i <= partCount; i++ {
			partData, ok := sess.parts[i]
			if !assert.True(m.t, ok, "missing part %d", i) {
				m.mu.Unlock()
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			all.Write(partData)
			sum := md5.Sum(partData)
			partHexes = append(partHexes, strings.ToUpper(hex.EncodeToString(sum[:])))
		}
		wantFileMD5 = emptyFileMD5Hex
		if sess.fileSize > 0 {
			wantFileMD5 = strings.ToUpper(fmt.Sprintf("%x", md5.Sum(all.Bytes())))
		}
		wantSliceMD5 = computeSliceDigest(wantFileMD5, partHexes)
		if fileMD5 != "" {
			assert.Equal(m.t, wantFileMD5, fileMD5, "fileMd5 mismatch")
		}
		if sliceMD5 != "" {
			assert.Equal(m.t, wantSliceMD5, sliceMD5, "sliceMd5 mismatch")
		}
		fileMD5 = wantFileMD5
	} else {
		// Pre-hashed upload (zero-byte or rapid upload hit): hashes were sent in initMultiUpload.
		assert.NotEmpty(m.t, sess.initFileMD5)
		wantFileMD5 = sess.initFileMD5
	}

	m.nextID.Add(1)
	fileID := strconv.FormatInt(10000+m.nextID.Load(), 10)
	sess.fileID = fileID
	file := api.File{
		ID:         api.FlexString(fileID),
		Name:       strings.ReplaceAll(sess.fileName, "'", `\'`),
		Size:       sess.fileSize,
		Md5:        strings.ToLower(wantFileMD5),
		CreateDate: api.Time(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)),
		LastOpTime: api.Time(time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)),
	}
	if sess.isFamily {
		m.familyFiles[sess.parentID] = append(m.familyFiles[sess.parentID], file)
	} else {
		m.personalFiles[sess.parentID] = append(m.personalFiles[sess.parentID], file)
	}
	m.lastCommitFile[uploadID] = wantFileMD5
	m.lastCommitSlice[uploadID] = wantSliceMD5
	m.mu.Unlock()

	m.writeJSON(w, map[string]any{
		"code": "SUCCESS",
		"file": map[string]any{
			"userFileId": fileID,
			"fileName":   file.Name,
			"fileSize":   file.Size,
			"fileMd5":    file.Md5,
			"createDate": "Jun 1, 2026, 10:00:00 AM",
		},
	})
}

func (m *mockCloud189Server) handleCreateBatchTask(w http.ResponseWriter, r *http.Request, isFamily bool) {
	require.NoError(m.t, r.ParseForm())
	taskType := r.FormValue("type")
	targetFolderID := r.FormValue("targetFolderId")
	targetFileName := r.FormValue("targetFileName")
	var tasks []api.BatchTaskInfo
	require.NoError(m.t, json.Unmarshal([]byte(r.FormValue("taskInfos")), &tasks))

	if taskType == taskTypeClearRecycle {
		m.mu.Lock()
		m.lastClearRecycle++
		m.mu.Unlock()
	}

	taskID := "task-" + m.nextIDStr()
	m.mu.Lock()
	m.lastTargetFileName = targetFileName
	m.batchTasks[taskID] = &mockBatchTask{
		taskType:       taskType,
		targetFolderID: targetFolderID,
		tasks:          tasks,
		isFamily:       isFamily,
	}
	m.mu.Unlock()
	m.writeJSON(w, api.CreateBatchTaskResponse{TaskID: taskID})
}

func (m *mockCloud189Server) handleCheckBatchTask(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	taskID := r.FormValue("taskId")

	m.mu.Lock()
	bt, ok := m.batchTasks[taskID]
	if !ok {
		m.mu.Unlock()
		m.writeJSON(w, map[string]any{"res_code": -1, "res_message": "unknown task"})
		return
	}
	bt.checks++
	conflictEnabled := m.batchConflictOnce[bt.taskType] && !bt.conflictSent
	if conflictEnabled {
		bt.conflictSent = true
	}
	failNow := m.batchFailNext && bt.checks >= 2
	if failNow {
		m.batchFailNext = false
	}
	m.mu.Unlock()

	if failNow {
		m.writeJSON(w, api.BatchTaskState{
			TaskID:      taskID,
			TaskStatus:  taskStatusComplete,
			FailedCount: 1,
		})
		return
	}
	if conflictEnabled {
		m.writeJSON(w, api.BatchTaskState{
			TaskID:     taskID,
			TaskStatus: taskStatusConflict,
		})
		return
	}
	if bt.checks == 1 {
		m.writeJSON(w, api.BatchTaskState{
			TaskID:     taskID,
			TaskStatus: taskStatusRunning,
			Process:    50,
		})
		return
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if !bt.done {
		bt.done = true
		m.applyBatchTaskLocked(bt)
	}
	m.writeJSON(w, api.BatchTaskState{
		TaskID:         taskID,
		TaskStatus:     taskStatusComplete,
		SuccessedCount: len(bt.tasks),
	})
}

func (m *mockCloud189Server) applyBatchTaskLocked(bt *mockBatchTask) {
	filesMap := m.personalFiles
	foldersMap := m.personalFolders
	if bt.isFamily {
		filesMap = m.familyFiles
		foldersMap = m.familyFolders
	}

	for _, task := range bt.tasks {
		switch bt.taskType {
		case taskTypeDelete:
			for parentID, list := range filesMap {
				for i, f := range list {
					if f.ID.String() == task.FileID {
						filesMap[parentID] = append(list[:i], list[i+1:]...)
						break
					}
				}
			}
			for parentID, list := range foldersMap {
				for i, d := range list {
					if d.ID.String() == task.FileID {
						foldersMap[parentID] = append(list[:i], list[i+1:]...)
						break
					}
				}
			}
		case taskTypeMove:
			for parentID, list := range filesMap {
				for i, f := range list {
					if f.ID.String() == task.FileID {
						filesMap[parentID] = append(list[:i], list[i+1:]...)
						filesMap[bt.targetFolderID] = append(filesMap[bt.targetFolderID], f)
						return
					}
				}
			}
			for parentID, list := range foldersMap {
				for i, d := range list {
					if d.ID.String() == task.FileID {
						foldersMap[parentID] = append(list[:i], list[i+1:]...)
						foldersMap[bt.targetFolderID] = append(foldersMap[bt.targetFolderID], d)
						return
					}
				}
			}
		case taskTypeCopy:
			for _, list := range filesMap {
				for _, f := range list {
					if f.ID.String() == task.FileID {
						cp := f
						cp.ID = api.FlexString(m.nextIDStr())
						if bt.tasks[0].DealWay == dealWayKeep {
							cp.Name = f.Name + " (1)"
						}
						filesMap[bt.targetFolderID] = append(filesMap[bt.targetFolderID], cp)
						return
					}
				}
			}
		}
	}
}

func (m *mockCloud189Server) handleGetConflictTaskInfo(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	taskID := r.FormValue("taskId")
	m.mu.Lock()
	bt := m.batchTasks[taskID]
	var tasks []api.BatchTaskInfo
	if bt != nil {
		for _, tk := range bt.tasks {
			tk.IsConflict = 1
			tasks = append(tasks, tk)
		}
	}
	m.mu.Unlock()
	m.writeJSON(w, api.BatchTaskConflictInfo{
		TaskID:    taskID,
		TaskInfos: tasks,
	})
}

func (m *mockCloud189Server) handleManageBatchTask(w http.ResponseWriter, r *http.Request) {
	require.NoError(m.t, r.ParseForm())
	taskID := r.FormValue("taskId")
	var tasks []api.BatchTaskInfo
	require.NoError(m.t, json.Unmarshal([]byte(r.FormValue("taskInfos")), &tasks))
	m.mu.Lock()
	if bt, ok := m.batchTasks[taskID]; ok {
		bt.tasks = tasks
		if len(tasks) > 0 {
			m.lastConflictDeal[bt.taskType] = tasks[0].DealWay
		}
	}
	m.mu.Unlock()
	m.writeJSON(w, map[string]any{"res_code": 0})
}

func newTestFsFromMock(t *testing.T, m *mockCloud189Server, mCfg configmap.Simple) *Fs {
	t.Helper()
	ctx := context.Background()
	if mCfg == nil {
		mCfg = configmap.Simple{}
	}
	if _, ok := mCfg["access_token"]; !ok {
		mCfg["access_token"] = m.accessToken
	}
	if _, ok := mCfg["refresh_token"]; !ok {
		mCfg["refresh_token"] = m.refreshToken
	}

	opt := new(Options)
	require.NoError(t, configmapSetForTest(mCfg, opt))
	if opt.CloudType == "" {
		opt.CloudType = "personal"
	}
	if opt.ListChunk <= 0 {
		opt.ListChunk = 1000
	}
	if opt.UploadConcurrency <= 0 {
		opt.UploadConcurrency = 3
	}
	if opt.UploadChunkSize == 0 {
		opt.UploadChunkSize = defaultChunkSize
	}

	ep := m.endpoints()
	httpClient := fshttp.NewClient(ctx)
	srv := newRestClientForTest(httpClient, ep.webURL)

	var initial *sessionState
	if opt.AccessToken != "" || opt.RefreshToken != "" {
		initial = &sessionState{
			accessToken:  opt.AccessToken,
			refreshToken: opt.RefreshToken,
		}
	}

	rootFolderID := opt.RootFolderID
	if opt.CloudType == "family" {
		if rootFolderID == "" || rootFolderID == personalRootFolderID {
			rootFolderID = ""
		}
	} else if rootFolderID == "" {
		rootFolderID = personalRootFolderID
	}

	var plainPass string
	if opt.Pass != "" {
		var revealErr error
		plainPass, revealErr = obscure.Reveal(opt.Pass)
		require.NoError(t, revealErr)
	}

	f := &Fs{
		name:       "test189",
		root:       "",
		opt:        *opt,
		familyID:   opt.FamilyID,
		endpoints:  ep,
		httpClient: httpClient,
		srv:        srv,
		pacer:      fs.NewPacer(ctx, pacer.NewDefault(pacer.MinSleep(time.Millisecond), pacer.MaxSleep(10*time.Millisecond))),
		auth: newAuthManager(httpClient, ep, authConfig{
			user:       opt.User,
			pass:       plainPass,
			vcode:      opt.VCode,
			smsCode:    opt.SmsCode,
			deviceID:   opt.DeviceID,
			clientSn:   opt.ClientSn,
			jgOpenID:   opt.JgOpenID,
			userFinger: opt.UserFinger,
		}, initial, mCfg),
		batchPollInterval: time.Millisecond,
	}

	require.NoError(t, f.auth.authenticate(ctx))
	if f.isFamily() && f.familyID == "" {
		var err error
		f.familyID, err = f.detectFamilyID(ctx)
		require.NoError(t, err)
	}
	f.dirCache = newDirCacheForTest(rootFolderID, f)
	f.features = (&fs.Features{CanHaveEmptyDirectories: true}).Fill(ctx, f)
	return f
}

func configmapSetForTest(m configmap.Simple, opt *Options) error {
	// Populate defaults matching fs.Register Options so configstruct works in unit tests.
	defaults := configmap.Simple{
		"cloud_type":         "personal",
		"rapid_upload":       "true",
		"upload_chunk_size":  defaultChunkSize.String(),
		"upload_concurrency": strconv.Itoa(defaultUploadConcurrency),
		"hard_delete":        "false",
		"list_chunk":         strconv.Itoa(defaultListChunk),
		"encoding":           (encoder.Display | encoder.EncodeBackSlash | encoder.EncodeSlash | encoder.EncodeInvalidUtf8 | encoder.EncodeCtl | encoder.EncodeDot).String(),
	}
	for k, v := range m {
		defaults[k] = v
	}
	return configstruct.Set(defaults, opt)
}

func newRestClientForTest(c *http.Client, _ string) *rest.Client {
	return rest.NewClient(c)
}

func newDirCacheForTest(rootID string, f *Fs) *dircache.DirCache {
	return dircache.New("", rootID, f)
}

// ------------------------------------------------------------
// Unit Tests
// ------------------------------------------------------------

func TestCryptoAndSigning(t *testing.T) {
	t.Run("rsa_roundtrip", func(t *testing.T) {
		priv, pubPEM := generateTestRSAKeyPair(t)
		ct, err := encryptSecret(pubPEM, "{NRP}", "my-password-123")
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(ct, "{NRP}"))
		pt := decryptTestRSA(t, priv, ct, "{NRP}")
		assert.Equal(t, "my-password-123", pt)

		_, err = encryptRSA("", "data")
		assert.Error(t, err)
		_, err = encryptRSA("not-a-pem", "data")
		assert.Error(t, err)
	})

	t.Run("aes_128_ecb_roundtrip", func(t *testing.T) {
		secret := "0123456789abcdefextra-bytes-ignored"
		plain := "fileName=hello%20world.txt&fileSize=12345&parentFolderId=-11"
		enc, err := encryptAES128ECB(plain, secret)
		require.NoError(t, err)
		assert.Equal(t, enc, strings.ToUpper(enc))
		assert.Equal(t, plain, decryptTestAES128ECB(t, enc, secret))

		_, err = encryptAES128ECB("data", "short")
		assert.Error(t, err)
	})

	t.Run("sorted_params", func(t *testing.T) {
		got := encodeSortedParams(map[string]string{
			"z": "last",
			"a": "first",
			"m": "mid",
		})
		assert.Equal(t, "a=first&m=mid&z=last", got)
		assert.Equal(t, "", encodeSortedParams(nil))
	})

	t.Run("hmac_sha1_signature", func(t *testing.T) {
		sig, err := signHMACSHA1(
			"0123456789abcdef0123456789abcdef",
			"sess-1",
			http.MethodGet,
			"https://api.cloud.189.cn/listFiles.action?foo=bar",
			"Mon, 02 Jan 2006 15:04:05 GMT",
			"ABCDEF1234",
		)
		require.NoError(t, err)
		expectedMAC := hmac.New(sha1.New, []byte("0123456789abcdef0123456789abcdef"))
		_, _ = expectedMAC.Write([]byte("SessionKey=sess-1&Operate=GET&RequestURI=/listFiles.action&Date=Mon, 02 Jan 2006 15:04:05 GMT&params=ABCDEF1234"))
		assert.Equal(t, strings.ToUpper(hex.EncodeToString(expectedMAC.Sum(nil))), sig)

		sigNoParams, err := signHMACSHA1(
			"0123456789abcdef0123456789abcdef",
			"sess-1",
			http.MethodPost,
			"https://api.cloud.189.cn/createFolder.action",
			"Mon, 02 Jan 2006 15:04:05 GMT",
			"",
		)
		require.NoError(t, err)
		expectedMAC2 := hmac.New(sha1.New, []byte("0123456789abcdef0123456789abcdef"))
		_, _ = expectedMAC2.Write([]byte("SessionKey=sess-1&Operate=POST&RequestURI=/createFolder.action&Date=Mon, 02 Jan 2006 15:04:05 GMT"))
		assert.Equal(t, strings.ToUpper(hex.EncodeToString(expectedMAC2.Sum(nil))), sigNoParams)
	})

	t.Run("chunk_size_and_slice_digest", func(t *testing.T) {
		assert.Equal(t, int64(10*fs.Mebi), canonicalSliceSize(0))
		assert.Equal(t, int64(10*fs.Mebi), canonicalSliceSize(int64(100*fs.Mebi)))
		assert.Equal(t, int64(20*fs.Mebi), canonicalSliceSize(int64(10*fs.Mebi*999+1)))
		assert.Equal(t, int64(50*fs.Mebi), canonicalSliceSize(int64(20*fs.Mebi*999+1)))
		assert.Equal(t, int64(70*fs.Mebi), canonicalSliceSize(int64(120*fs.Gibi)))

		// Small configured chunk is honored for small files, but scaled up for very large files.
		assert.Equal(t, int64(fs.Mebi), effectiveChunkSize(int64(5*fs.Mebi), fs.Mebi))
		assert.Equal(t, int64(20*fs.Mebi), effectiveChunkSize(int64(15*fs.Gibi), 10*fs.Mebi))

		assert.Equal(t, 1, uploadPartCount(0, 1024))
		assert.Equal(t, 1, uploadPartCount(1024, 1024))
		assert.Equal(t, 3, uploadPartCount(2049, 1024))

		h1 := strings.ToUpper(fmt.Sprintf("%x", md5.Sum([]byte("part1"))))
		h2 := strings.ToUpper(fmt.Sprintf("%x", md5.Sum([]byte("part2"))))
		assert.Equal(t, h1, computeSliceDigest(h1, []string{h1}))
		wantMulti := strings.ToUpper(fmt.Sprintf("%x", md5.Sum([]byte(h1+"\n"+h2))))
		assert.Equal(t, wantMulti, computeSliceDigest(h1, []string{h1, h2}))
	})

	t.Run("parse_upload_headers", func(t *testing.T) {
		got := parseUploadHeaders("Content-MD5=abc==&Authorization=AWS key:sig=&Date=Mon")
		assert.Equal(t, map[string]string{
			"Content-MD5":   "abc==",
			"Authorization": "AWS key:sig=",
			"Date":          "Mon",
		}, got)
	})
}

func TestPasswordLoginRedirectAndLegacyPage(t *testing.T) {
	ctx := context.Background()

	t.Run("redirect_flow_persists_tokens_device_id_and_finger", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		m := configmap.Simple{
			"user": "13800138000",
			"pass": obscure.MustObscure("secret-pass"),
		}
		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{
			user: "13800138000",
			pass: "secret-pass",
		}, nil, m)
		require.NoError(t, am.authenticate(ctx))

		sess, _ := am.snapshot()
		require.NotNil(t, sess)
		assert.Equal(t, "tester@189.cn", sess.loginName)
		assert.Equal(t, "access-token-001", m["access_token"])
		assert.Equal(t, "refresh-token-001", m["refresh_token"])
		assert.Equal(t, "DEV-COOKIE-999", m["device_id"])
		assert.NotEmpty(t, m["user_finger"])
	})

	t.Run("legacy_html_page_login", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		srv.loginMode = "page"
		m := configmap.Simple{}
		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{
			user: "13800138000",
			pass: "secret-pass",
		}, nil, m)
		require.NoError(t, am.authenticate(ctx))
	})

	t.Run("headless_captcha_returns_actionable_error", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		srv.needCaptcha = true
		m := configmap.Simple{}
		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{
			user: "13800138000",
			pass: "secret-pass",
		}, nil, m)
		err := am.authenticate(ctx)
		require.ErrorIs(t, err, ErrCaptchaRequired)
	})

	t.Run("headless_second_device_auth_and_presupplied_sms", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		srv.needSecondAuth = true
		m := configmap.Simple{}
		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{
			user: "13800138000",
			pass: "secret-pass",
		}, nil, m)
		err := am.authenticate(ctx)
		require.ErrorIs(t, err, ErrSecondDeviceAuth)
		assert.Equal(t, 1, srv.smsSentCount)

		// Now with sms_code pre-filled, login completes headlessly and stores DEVICEID.
		m2 := configmap.Simple{}
		am2 := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{
			user:    "13800138000",
			pass:    "secret-pass",
			smsCode: "654321",
		}, nil, m2)
		require.NoError(t, am2.authenticate(ctx))
		assert.Equal(t, "DEV-SMS-777", m2["device_id"])
	})

	t.Run("interactive_config_state_machine_captcha_and_sms", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		srv.needCaptcha = true
		srv.needSecondAuth = true

		// Exercise encode/decode of pendingLoginState with cookies across StatePush/StatePop.
		st := &pendingLoginState{
			Lt:               "lt-1",
			ReqID:            "req-1",
			ParamID:          "param-1",
			SecondAuthMobile: "138****8000",
			Cookies:          []*http.Cookie{{Name: "JSESSIONID", Value: "abc123"}},
		}
		encoded, err := encodePendingState(st)
		require.NoError(t, err)
		pushed := fs.StatePush("verify_sms", encoded)
		nextState, popped := fs.StatePop(pushed)
		assert.Equal(t, "verify_sms", nextState)
		decoded, err := decodePendingState(popped)
		require.NoError(t, err)
		assert.Equal(t, "138****8000", decoded.SecondAuthMobile)
		require.Len(t, decoded.Cookies, 1)
		assert.Equal(t, "JSESSIONID", decoded.Cookies[0].Name)

		// Exercise interactive Config end-to-end against mock server:
		// prepareLogin -> captcha prompt -> submitLogin -> SMS prompt -> submitSecondAuthSMS.
		m := configmap.Simple{
			"user": "13800138000",
			"pass": obscure.MustObscure("secret-pass"),
		}
		am := newConfigAuthManager(ctx, m)
		am.endpoints = srv.endpoints()
		am.baseClient = srv.server.Client()
		am.restClient = newRestClientForTest(srv.server.Client(), srv.endpoints().webURL)

		loginState, imgBytes, err := am.prepareLogin(ctx)
		require.NoError(t, err)
		require.NotEmpty(t, imgBytes)

		capOut, err := promptForCaptcha(loginState, imgBytes)
		require.NoError(t, err)
		capState, encCap := fs.StatePop(capOut.State)
		assert.Equal(t, "verify_captcha", capState)
		decCapState, err := decodePendingState(encCap)
		require.NoError(t, err)
		defer func() { _ = os.Remove(decCapState.CaptchaFile) }()

		nextPending, _, err := am.submitLogin(ctx, decCapState, "ABCD")
		var smsErr *SecondDeviceAuthError
		require.ErrorAs(t, err, &smsErr)
		require.NotNil(t, nextPending)

		smsOut, err := promptForSMS(nextPending)
		require.NoError(t, err)
		assert.Equal(t, "config_sms_code", smsOut.Option.Name)
		assert.Contains(t, smsOut.Option.Help, "138****8000")

		smsState, encSMS := fs.StatePop(smsOut.State)
		assert.Equal(t, "verify_sms", smsState)
		decSMSState, err := decodePendingState(encSMS)
		require.NoError(t, err)
		_, err = am.submitSecondAuthSMS(ctx, decSMSState, "654321")
		require.NoError(t, err)
		// Exercise Config state branches directly.
		_, err = Config(ctx, "test", configmap.Simple{}, fs.ConfigIn{State: ""})
		require.Error(t, err)

		out, err := Config(ctx, "test", configmap.Simple{"access_token": "tok"}, fs.ConfigIn{State: ""})
		require.NoError(t, err)
		assert.Equal(t, "reauth_confirm", out.State)

		out, err = Config(ctx, "test", configmap.Simple{"access_token": "tok"}, fs.ConfigIn{State: "reauth_confirm", Result: "false"})
		require.NoError(t, err)
		assert.Nil(t, out)

		_, err = Config(ctx, "test", configmap.Simple{}, fs.ConfigIn{State: "bogus"})
		require.Error(t, err)
	})
}

func TestNewFsValidationAndBasics(t *testing.T) {
	ctx := context.Background()

	_, err := NewFs(ctx, "test", "", configmap.Simple{})
	require.Error(t, err)

	_, err = NewFs(ctx, "test", "", configmap.Simple{
		"access_token": "tok",
		"cloud_type":   "invalid",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "invalid cloud_type")

	_, err = NewFs(ctx, "test", "", configmap.Simple{
		"access_token":      "tok",
		"upload_chunk_size": "10",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "out of bounds")

	f := &Fs{name: "my189", root: "sub"}
	assert.Equal(t, "my189", f.Name())
	assert.Equal(t, "sub", f.Root())
	assert.Equal(t, "Cloud189 personal root 'sub'", f.String())
	assert.Equal(t, fs.ModTimeNotSupported, f.Precision())
	assert.True(t, f.Hashes().Contains(hash.MD5))
	assert.ErrorIs(t, (&Object{}).SetModTime(ctx, time.Now()), fs.ErrorCantSetModTime)
	assert.Equal(t, "<nil>", (*Object)(nil).String())
}

func TestListPaginationAndEntryConversion(t *testing.T) {
	ctx := context.Background()
	srv := newMockCloud189Server(t)

	// Seed 3 folders + 4 files (7 items total) with pageSize=2 -> 4 pages!
	// Include Cloud189 single-quote escaping (\') and NBSP timestamp.
	srv.personalFolders[personalRootFolderID] = []api.Folder{
		{ID: "d1", Name: `dir\'one`, LastOpTime: api.Time(time.Date(2026, 1, 1, 8, 0, 0, 0, time.UTC))},
		{ID: "d2", Name: `dir＼two`, LastOpTime: api.Time(time.Date(2026, 1, 2, 8, 0, 0, 0, time.UTC))},
		{ID: "d3", Name: "empty-dir"},
	}
	srv.personalFiles[personalRootFolderID] = []api.File{
		{ID: "f1", Name: `quote\'file.txt`, Size: 123, Md5: "ABCDEF0123456789ABCDEF0123456789", LastOpTime: api.Time(time.Date(2026, 2, 1, 12, 0, 0, 0, time.UTC))},
		{ID: "f2", Name: "second.bin", Size: 456, Md5: "0123456789abcdef0123456789abcdef"},
		{ID: "f3", Name: "third.bin", Size: 789, Md5: ""},
		{ID: "f4", Name: "fourth.txt", Size: 0, Md5: emptyFileMD5Hex},
	}

	// Also verify NBSP (U+202F) timestamp parsing inside JSON listing responses.
	f := newTestFsFromMock(t, srv, configmap.Simple{"list_chunk": "2"})
	origHandler := srv.server.Config.Handler
	srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/listFiles.action") && r.URL.Query().Get("pageNum") == "3" {
			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			_, _ = io.WriteString(w, `{"fileListAO":{"count":2,"folderList":[],"fileList":[{"id":"f2","name":"second.bin","size":456,"md5":"0123456789abcdef0123456789abcdef","lastOpTime":"Aug 11, 2026, 10:37:18\u202fPM"},{"id":"f3","name":"third.bin","size":789,"md5":""}]}}`)
			return
		}
		origHandler.ServeHTTP(w, r)
	})
	entries, err := f.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, entries, 7)

	byName := map[string]fs.DirEntry{}
	for _, e := range entries {
		byName[path.Base(e.Remote())] = e
	}

	d1, ok := byName["dir'one"].(fs.Directory)
	require.True(t, ok, "expected unescaped directory dir'one")
	assert.Equal(t, "d1", d1.ID())

	d2, ok := byName[`dir\two`].(fs.Directory)
	require.True(t, ok, "expected backslash-decoded directory dir\\two in %v (enc=%q)", byName, f.opt.Enc.String())
	assert.Equal(t, "d2", d2.ID())

	// Verify FindLeaf encodes backslash back to full-width form when querying Cloud189.
	leafID, leafFound, err := f.FindLeaf(ctx, personalRootFolderID, `dir\two`)
	require.NoError(t, err)
	assert.True(t, leafFound)
	assert.Equal(t, "d2", leafID)

	o1, ok := byName["quote'file.txt"].(*Object)
	require.True(t, ok, "expected unescaped object quote'file.txt")
	assert.Equal(t, int64(123), o1.Size())
	assert.Equal(t, "f1", o1.ID())
	assert.Equal(t, personalRootFolderID, o1.ParentID())
	h, err := o1.Hash(ctx, hash.MD5)
	require.NoError(t, err)
	assert.Equal(t, "abcdef0123456789abcdef0123456789", h)
	_, err = o1.Hash(ctx, hash.SHA256)
	assert.ErrorIs(t, err, hash.ErrUnsupported)

	o2 := byName["second.bin"].(*Object)
	assert.Equal(t, 2026, o2.ModTime(ctx).UTC().Year())
	assert.Equal(t, time.August, o2.ModTime(ctx).UTC().Month())
	assert.Equal(t, 11, o2.ModTime(ctx).UTC().Day())

	// NewObject checks: file, dir, missing, root.
	found, err := f.NewObject(ctx, "quote'file.txt")
	require.NoError(t, err)
	assert.Equal(t, "f1", found.(*Object).ID())

	_, err = f.NewObject(ctx, "dir'one")
	assert.ErrorIs(t, err, fs.ErrorIsDir)

	_, err = f.NewObject(ctx, "")
	assert.ErrorIs(t, err, fs.ErrorIsDir)

	_, err = f.NewObject(ctx, "does-not-exist.txt")
	assert.ErrorIs(t, err, fs.ErrorObjectNotFound)
}

type testObjectInfo struct {
	remote  string
	size    int64
	modTime time.Time
	md5     string
	fs      fs.Info
}

func (o testObjectInfo) Fs() fs.Info                           { return o.fs }
func (o testObjectInfo) String() string                        { return o.remote }
func (o testObjectInfo) Remote() string                        { return o.remote }
func (o testObjectInfo) Size() int64                           { return o.size }
func (o testObjectInfo) ModTime(ctx context.Context) time.Time { return o.modTime }
func (o testObjectInfo) Storable() bool                        { return true }
func (o testObjectInfo) Hash(ctx context.Context, ty hash.Type) (string, error) {
	if ty == hash.MD5 {
		return o.md5, nil
	}
	return "", hash.ErrUnsupported
}

func TestChunkedUploadZeroByteUnknownSizeAndRapidUpload(t *testing.T) {
	ctx := context.Background()

	t.Run("multipart_chunked_upload_and_ranged_download", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		f := newTestFsFromMock(t, srv, configmap.Simple{
			"upload_chunk_size":  "100Ki", // 100 KiB chunks
			"upload_concurrency": "3",
			"rapid_upload":       "false",
		})

		payload := bytes.Repeat([]byte("0123456789abcdef"), 20000) // 320 KiB -> 4 chunks!
		src := testObjectInfo{
			remote:  "multi chunk.bin",
			size:    int64(len(payload)),
			modTime: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
			fs:      f,
		}
		obj, err := f.Put(ctx, bytes.NewReader(payload), src)
		require.NoError(t, err)
		assert.Equal(t, int64(len(payload)), obj.Size())
		assert.Equal(t, 4, srv.putCount, "320 KiB with 100 KiB chunks should upload 4 parts")

		wantMD5 := fmt.Sprintf("%x", md5.Sum(payload))
		gotMD5, err := obj.Hash(ctx, hash.MD5)
		require.NoError(t, err)
		assert.Equal(t, wantMD5, gotMD5)

		// Full download (follows 302 redirect).
		rc, err := obj.Open(ctx)
		require.NoError(t, err)
		downloaded, err := io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())
		assert.Equal(t, payload, downloaded)

		// Ranged read (bytes 1024..2047).
		rcRange, err := obj.Open(ctx, &fs.RangeOption{Start: 1024, End: 2047})
		require.NoError(t, err)
		sliceData, err := io.ReadAll(rcRange)
		require.NoError(t, err)
		require.NoError(t, rcRange.Close())
		assert.Equal(t, payload[1024:2048], sliceData)
	})

	t.Run("zero_byte_upload", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		f := newTestFsFromMock(t, srv, nil)
		obj, err := f.Put(ctx, bytes.NewReader(nil), testObjectInfo{remote: "empty.txt", size: 0, fs: f})
		require.NoError(t, err)
		assert.Equal(t, int64(0), obj.Size())
		gotMD5, err := obj.Hash(ctx, hash.MD5)
		require.NoError(t, err)
		assert.Equal(t, strings.ToLower(emptyFileMD5Hex), gotMD5)
	})

	t.Run("unknown_size_put_stream", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		f := newTestFsFromMock(t, srv, nil)
		data := []byte("streamed-without-known-size")
		obj, err := f.PutStream(ctx, io.NopCloser(bytes.NewReader(data)), testObjectInfo{remote: "stream.txt", size: -1, fs: f})
		require.NoError(t, err)
		assert.Equal(t, int64(len(data)), obj.Size())
	})

	t.Run("rapid_upload_single_part_skips_put", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		f := newTestFsFromMock(t, srv, configmap.Simple{"rapid_upload": "true"})

		data := bytes.Repeat([]byte("rapid-single"), 100)
		md5Hex := fmt.Sprintf("%x", md5.Sum(data))
		srv.multiExistMD5s[strings.ToUpper(md5Hex)] = true

		src := testObjectInfo{remote: "rapid-single.bin", size: int64(len(data)), md5: md5Hex, fs: f}
		obj, err := f.Put(ctx, bytes.NewReader(data), src)
		require.NoError(t, err)
		assert.Equal(t, 0, srv.putCount, "rapid upload hit should skip PUT")
		assert.Equal(t, int64(len(data)), obj.Size())
	})

	t.Run("rapid_upload_multipart_via_createUploadFile_and_disable_toggle", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		data := bytes.Repeat([]byte("rapid-multi"), 20000) // 220 KiB
		md5Hex := fmt.Sprintf("%x", md5.Sum(data))
		srv.rapidCreateMD5s[strings.ToUpper(md5Hex)] = true

		// Enabled: hits createUploadFile and commits without PUTs using form-encoded body.
		fEnabled := newTestFsFromMock(t, srv, configmap.Simple{
			"rapid_upload":      "true",
			"upload_chunk_size": "100Ki",
		})
		src := testObjectInfo{remote: "rapid-multi.bin", size: int64(len(data)), md5: md5Hex, fs: fEnabled}
		obj, err := fEnabled.Put(ctx, bytes.NewReader(data), src)
		require.NoError(t, err)
		assert.Equal(t, 0, srv.putCount)
		assert.Equal(t, int64(len(data)), obj.Size())
		assert.Equal(t, http.MethodPost, srv.lastRapidCommitMethod)
		assert.Equal(t, "3", srv.lastRapidCommitForm.Get("opertype"))
		assert.Equal(t, "1", srv.lastRapidCommitForm.Get("resumePolicy"))
		assert.NotEmpty(t, srv.lastRapidCommitForm.Get("uploadFileId"))
		assert.Equal(t, "0", srv.lastRapidCommitForm.Get("isLog"))
		assert.Empty(t, srv.lastRapidCommitHeaders.Get("FamilyId"))

		// Disabled: uploads all 3 chunks normally.
		fDisabled := newTestFsFromMock(t, srv, configmap.Simple{
			"rapid_upload":      "false",
			"upload_chunk_size": "100Ki",
		})
		obj2, err := fDisabled.Put(ctx, bytes.NewReader(data), testObjectInfo{remote: "normal-multi.bin", size: int64(len(data)), fs: fDisabled})
		require.NoError(t, err)
		assert.Equal(t, 3, srv.putCount)
		assert.Equal(t, int64(len(data)), obj2.Size())
	})
}

func TestBatchTasksMoveCopyDirMoveDeleteAndQuota(t *testing.T) {
	ctx := context.Background()
	srv := newMockCloud189Server(t)
	f := newTestFsFromMock(t, srv, configmap.Simple{"hard_delete": "true"})

	// Mkdir & Rmdir empty check
	require.NoError(t, f.Mkdir(ctx, "dirA"))
	require.NoError(t, f.Mkdir(ctx, "dirB"))
	require.NoError(t, f.Mkdir(ctx, "dirC"))
	require.NoError(t, f.Mkdir(ctx, "dirA/nested"))

	// Put file into dirA/nested so dirA is non-empty
	payload := []byte("hello batch")
	_, err := f.Put(ctx, bytes.NewReader(payload), testObjectInfo{remote: "dirA/nested/file.txt", size: int64(len(payload)), fs: f})
	require.NoError(t, err)

	err = f.Rmdir(ctx, "dirA/nested")
	assert.ErrorIs(t, err, fs.ErrorDirectoryNotEmpty)

	// Copy with conflict resolution (checkBatchTask=2 -> getConflictTaskInfo -> manageBatchTask dealWay=3 -> complete)
	srv.batchConflictOnce[taskTypeCopy] = true
	srcObj, err := f.NewObject(ctx, "dirA/nested/file.txt")
	require.NoError(t, err)
	copied, err := f.Copy(ctx, srcObj, "dirB/copied.txt")
	require.NoError(t, err)
	assert.Equal(t, "dirB/copied.txt", copied.Remote())
	assert.Equal(t, int64(len(payload)), copied.Size())
	assert.Equal(t, dealWayOverwrite, srv.lastConflictDeal[taskTypeCopy])

	// Same-directory copy with a new name must use dealWayKeep (2) so source is not overwritten.
	srv.batchConflictOnce[taskTypeCopy] = true
	sameDirCopy, err := f.Copy(ctx, srcObj, "dirA/nested/file-copy.txt")
	require.NoError(t, err)
	assert.Equal(t, "dirA/nested/file-copy.txt", sameDirCopy.Remote())
	assert.NotEqual(t, srcObj.(*Object).ID(), sameDirCopy.(*Object).ID())
	assert.Equal(t, dealWayKeep, srv.lastConflictDeal[taskTypeCopy])

	// Direct OpenChunkWriter with an fs.Object source (pre-hashes via hashObjectSlices).
	info, cw, err := f.OpenChunkWriter(ctx, "dirB/direct-cw.txt", srcObj)
	require.NoError(t, err)
	assert.Equal(t, int64(defaultChunkSize), info.ChunkSize)
	n, err := cw.WriteChunk(ctx, 0, bytes.NewReader(payload))
	require.NoError(t, err)
	assert.Equal(t, int64(len(payload)), n)
	require.NoError(t, cw.Close(ctx))

	// Overwrite existing object via Put -> Update.
	updatedPayload := []byte("updated content 123456")
	updatedObj, err := f.Put(ctx, bytes.NewReader(updatedPayload), testObjectInfo{remote: "dirA/nested/file.txt", size: int64(len(updatedPayload)), fs: f})
	require.NoError(t, err)
	assert.Equal(t, int64(len(updatedPayload)), updatedObj.Size())

	// Transient 503 error during About is retried cleanly by pacer.
	var quotaCalls atomic.Int32
	origHandler := srv.server.Config.Handler
	srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/portal/getUserSizeInfo.action") && quotaCalls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		origHandler.ServeHTTP(w, r)
	})
	usageAfterRetry, err := f.About(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1024*fs.Gibi), *usageAfterRetry.Total)
	assert.Equal(t, int32(2), quotaCalls.Load())

	// UserInfo & keepAlive + Shutdown.
	ui, err := f.UserInfo(ctx)
	require.NoError(t, err)
	assert.Equal(t, "u-42", ui["Id"])
	assert.Equal(t, "Tester", ui["Name"])
	require.NoError(t, f.auth.keepAlive(ctx))
	require.NoError(t, f.Shutdown(ctx))

	// Move file with rename into a directory containing a restricted character (':')
	// and verify createBatchTask encodes targetFileName with FromStandardName.
	require.NoError(t, f.Mkdir(ctx, "dir:target"))
	moved, err := f.Move(ctx, copied, "dir:target/moved.txt")
	require.NoError(t, err)
	assert.Equal(t, "dir:target/moved.txt", moved.Remote())
	assert.Equal(t, f.opt.Enc.FromStandardName("dir:target"), srv.lastTargetFileName)

	// Move out again with rename before Remove/DirMove checks.
	moved, err = f.Move(ctx, moved, "dirC/moved.txt")
	require.NoError(t, err)
	assert.Equal(t, "dirC/moved.txt", moved.Remote())

	// Remove with hard_delete=true runs DELETE + CLEAR_RECYCLE
	require.NoError(t, moved.Remove(ctx))
	assert.Equal(t, 1, srv.lastClearRecycle)

	// DirMove empty directory dirC -> dirB/dirC-renamed
	require.NoError(t, f.DirMove(ctx, f, "dirC", "dirB/dirC-renamed"))

	// Purge non-empty dirA succeeds
	require.NoError(t, f.Purge(ctx, "dirA"))

	// Batch task failure surfaces an error
	require.NoError(t, f.Mkdir(ctx, "failDir"))
	srv.batchFailNext = true
	err = f.Rmdir(ctx, "failDir")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed")

	// About quota
	usage, err := f.About(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(1024*fs.Gibi), *usage.Total)
	assert.Equal(t, int64(100*fs.Mebi), *usage.Used)
}

func TestAuthExpiryRefreshAndConcurrentReloginRetry(t *testing.T) {
	ctx := context.Background()

	t.Run("invalid_session_triggers_refresh_and_retries", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		f := newTestFsFromMock(t, srv, nil)

		// Force refreshSession to fail once with UserInvalidOpenToken so the backend
		// falls through to refreshToken.do -> getSessionForPC.action -> retries About.
		srv.mu.Lock()
		srv.refreshSessFail = true
		srv.mu.Unlock()

		var aboutCalls atomic.Int32
		origHandler := srv.server.Config.Handler
		srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/portal/getUserSizeInfo.action") {
				if aboutCalls.Add(1) == 1 {
					// Simulate expired session on first About call.
					srv.writeJSON(w, map[string]any{"res_code": "InvalidSessionKey", "res_message": "expired"})
					return
				}
			}
			origHandler.ServeHTTP(w, r)
		})

		usage, err := f.About(ctx)
		require.NoError(t, err)
		assert.Equal(t, int64(1024*fs.Gibi), *usage.Total)
		assert.Equal(t, int32(2), aboutCalls.Load(), "About should retry once after session refresh")
		assert.GreaterOrEqual(t, srv.refreshSessCount, 1)
		assert.Equal(t, 1, srv.refreshTokenCount)
		assert.Contains(t, f.opt.AccessToken, "access-token-001")
	})

	t.Run("full_relogin_fallback_and_concurrent_dedup", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		cfg := configmap.Simple{
			"user":          "13800138000",
			"pass":          obscure.MustObscure("secret-pass"),
			"access_token":  srv.accessToken,
			"refresh_token": srv.refreshToken,
		}
		f := newTestFsFromMock(t, srv, cfg)

		// Expire both session and refresh token so concurrent callers force a single re-login.
		srv.mu.Lock()
		srv.refreshSessFail = true
		srv.refreshTokenFail = true
		srv.mu.Unlock()

		var aboutCalls atomic.Int32
		origHandler := srv.server.Config.Handler
		srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/portal/getUserSizeInfo.action") {
				if aboutCalls.Add(1) <= 4 {
					srv.writeJSON(w, map[string]any{"res_code": "InvalidSessionKey", "res_message": "expired"})
					return
				}
			}
			origHandler.ServeHTTP(w, r)
		})

		const workers = 4
		var wg sync.WaitGroup
		errs := make([]error, workers)
		for i := range workers {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				_, errs[idx] = f.About(ctx)
			}(i)
		}
		wg.Wait()
		for i, err := range errs {
			require.NoError(t, err, "worker %d failed", i)
		}
		// Because generation counter deduplicates concurrent refreshes, only 1 password login occurs.
		assert.Equal(t, 1, srv.loginCount, "concurrent session expiry should trigger exactly one re-login")
		assert.NotEmpty(t, cfg["access_token"])
	})
}

func TestFamilyCloudEndToEnd(t *testing.T) {
	ctx := context.Background()
	srv := newMockCloud189Server(t)
	srv.familyList = []api.FamilyInfo{
		{FamilyID: 888001, RemarkName: "tester"},
	}

	f := newTestFsFromMock(t, srv, configmap.Simple{
		"cloud_type": "family",
		"family_id":  "", // auto-detect via getFamilyList.action
	})
	assert.Equal(t, "888001", f.familyID)

	require.NoError(t, f.Mkdir(ctx, "docs"))
	payload := []byte("family file content")
	obj, err := f.Put(ctx, bytes.NewReader(payload), testObjectInfo{remote: "docs/note.txt", size: int64(len(payload)), fs: f})
	require.NoError(t, err)

	// Verify family rename uses GET (as required by Cloud189 family API).
	moved, err := f.Move(ctx, obj, "docs/renamed.txt")
	require.NoError(t, err)
	assert.Equal(t, http.MethodGet, srv.lastRenameMethod)

	rc, err := moved.Open(ctx)
	require.NoError(t, err)
	got, err := io.ReadAll(rc)
	require.NoError(t, err)
	require.NoError(t, rc.Close())
	assert.Equal(t, payload, got)

	usage, err := f.About(ctx)
	require.NoError(t, err)
	assert.Equal(t, int64(2048*fs.Gibi), *usage.Total)

	// Verify family rapid-upload commit sends ResumePolicy, UploadFileId, FamilyId as HTTP headers
	// with no query parameters.
	famRapidData := bytes.Repeat([]byte("family-rapid"), 10000) // 120 KiB > 100 KiB
	famRapidMD5 := fmt.Sprintf("%x", md5.Sum(famRapidData))
	srv.mu.Lock()
	srv.rapidCreateMD5s[strings.ToUpper(famRapidMD5)] = true
	srv.putCount = 0
	srv.mu.Unlock()

	fRapid := newTestFsFromMock(t, srv, configmap.Simple{
		"cloud_type":        "family",
		"family_id":         "888001",
		"rapid_upload":      "true",
		"upload_chunk_size": "100Ki",
	})
	rapidObj, err := fRapid.Put(ctx, bytes.NewReader(famRapidData), testObjectInfo{
		remote: "docs/family-rapid.bin",
		size:   int64(len(famRapidData)),
		md5:    famRapidMD5,
		fs:     fRapid,
	})
	require.NoError(t, err)
	assert.Equal(t, 0, srv.putCount, "family rapid upload hit should skip PUT")
	assert.Equal(t, int64(len(famRapidData)), rapidObj.Size())
	gotMD5, err := rapidObj.Hash(ctx, hash.MD5)
	require.NoError(t, err)
	assert.Equal(t, famRapidMD5, gotMD5)

	assert.Equal(t, http.MethodPost, srv.lastRapidCommitMethod)
	assert.Equal(t, "1", srv.lastRapidCommitHeaders.Get("ResumePolicy"))
	assert.NotEmpty(t, srv.lastRapidCommitHeaders.Get("UploadFileId"))
	assert.Equal(t, "888001", srv.lastRapidCommitHeaders.Get("FamilyId"))
	assert.Empty(t, srv.lastRapidCommitQuery.Get("familyId"))
	assert.Empty(t, srv.lastRapidCommitQuery.Get("uploadFileId"))
	assert.Empty(t, srv.lastRapidCommitQuery.Get("resumePolicy"))
}

func TestSessionSnapshotCopyOnWrite(t *testing.T) {
	ctx := context.Background()

	t.Run("refresh_and_clear_do_not_mutate_earlier_snapshots", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		cfg := configmap.Simple{}
		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{}, &sessionState{
			accessToken:  srv.accessToken,
			refreshToken: srv.refreshToken,
		}, cfg)
		require.NoError(t, am.authenticate(ctx))

		snap1, gen1 := am.snapshot()
		require.NotNil(t, snap1)
		orig1 := *snap1

		// Force refreshSession -> UserInvalidOpenToken -> refreshToken -> refreshSession.
		srv.mu.Lock()
		srv.refreshSessFail = true
		srv.mu.Unlock()

		require.NoError(t, am.ensureSessionRefreshed(ctx, gen1))

		snap2, gen2 := am.snapshot()
		require.NotNil(t, snap2)
		assert.Greater(t, gen2, gen1, "gen must advance when session changes")
		assert.NotSame(t, snap1, snap2, "refresh must install a new sessionState pointer")
		assert.NotEqual(t, orig1.accessToken, snap2.accessToken)
		assert.NotEqual(t, orig1.sessionKey, snap2.sessionKey)
		assert.NotEqual(t, orig1.sessionSecret, snap2.sessionSecret)
		assert.Equal(t, orig1, *snap1, "earlier snapshot must not be mutated by refresh")

		// Clear refreshToken (e.g. when refresh fails without password fallback) and verify snap2 stays intact.
		orig2 := *snap2
		srv.mu.Lock()
		srv.refreshSessFail = true
		srv.refreshTokenFail = true
		srv.mu.Unlock()

		err := am.ensureSessionRefreshed(ctx, gen2)
		require.Error(t, err)

		snap3, gen3 := am.snapshot()
		require.NotNil(t, snap3)
		assert.Greater(t, gen3, gen2, "gen must advance when refreshToken is cleared")
		assert.NotSame(t, snap2, snap3, "clearRefreshToken must install a new sessionState pointer")
		assert.Empty(t, snap3.refreshToken)
		assert.Equal(t, orig2, *snap2, "earlier snapshot must not be mutated when refreshToken is cleared")
	})

	t.Run("noop_refresh_does_not_bump_gen", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		origHandler := srv.server.Config.Handler
		fixedResp := api.AppSessionResponse{
			UserSessionResponse: api.UserSessionResponse{
				ResCode:             "0",
				LoginName:           "tester@189.cn",
				KeepAlive:           300,
				SessionKey:          "fixed-session-key",
				SessionSecret:       "0123456789abcdef0123456789abcdef",
				FamilySessionKey:    "fixed-session-key",
				FamilySessionSecret: "0123456789abcdef0123456789abcdef",
			},
			AccessToken:  srv.accessToken,
			RefreshToken: srv.refreshToken,
		}
		srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/getSessionForPC.action") {
				srv.writeJSON(w, fixedResp)
				return
			}
			origHandler.ServeHTTP(w, r)
		})

		am := newAuthManager(srv.server.Client(), srv.endpoints(), authConfig{}, &sessionState{
			accessToken:  srv.accessToken,
			refreshToken: srv.refreshToken,
		}, nil)
		require.NoError(t, am.authenticate(ctx))

		snapBefore, genBefore := am.snapshot()
		require.NoError(t, am.ensureSessionRefreshed(ctx, genBefore))
		snapAfter, genAfter := am.snapshot()
		assert.Equal(t, genBefore, genAfter, "gen must not bump when session fields are unchanged")
		assert.Same(t, snapBefore, snapAfter)
	})
}

func TestSingleFileRemote(t *testing.T) {
	ctx := context.Background()
	srv := newMockCloud189Server(t)
	srv.personalFolders[personalRootFolderID] = []api.Folder{
		{ID: "d-sub", Name: "sub", LastOpTime: api.Time(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))},
	}
	srv.personalFiles["d-sub"] = []api.File{
		{
			ID:         "f-solo",
			Name:       "solo.txt",
			Size:       42,
			Md5:        "0123456789abcdef0123456789abcdef",
			LastOpTime: api.Time(time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)),
		},
	}

	var listCalls atomic.Int32
	origHandler := srv.server.Config.Handler
	srv.server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/listFiles.action") {
			listCalls.Add(1)
		}
		origHandler.ServeHTTP(w, r)
	})

	baseCfg := configmap.Simple{
		"user":     "13800138000",
		"pass":     obscure.MustObscure("secret-pass"),
		"encoding": (encoder.Display | encoder.EncodeBackSlash | encoder.EncodeSlash | encoder.EncodeInvalidUtf8 | encoder.EncodeCtl | encoder.EncodeDot).String(),
	}

	// Empty root skips FindRoot probing completely (zero listFiles calls during NewFs).
	listCalls.Store(0)
	rootFs, err := newFsWithEndpoints(ctx, "test189", "", baseCfg, srv.endpoints(), srv.server.Client())
	require.NoError(t, err)
	assert.Equal(t, "", rootFs.Root())
	assert.Equal(t, int32(0), listCalls.Load(), "empty root should not issue listFiles calls in NewFs")
	require.NoError(t, rootFs.(*Fs).Shutdown(ctx))

	// Existing directory root resolves normally.
	dirFs, err := newFsWithEndpoints(ctx, "test189", "sub", baseCfg, srv.endpoints(), srv.server.Client())
	require.NoError(t, err)
	assert.Equal(t, "sub", dirFs.Root())
	entries, err := dirFs.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, entries, 1)
	assert.Equal(t, "solo.txt", entries[0].Remote())
	require.NoError(t, dirFs.(*Fs).Shutdown(ctx))

	// Single-file root returns (f, fs.ErrorIsFile) with f rooted at the parent directory.
	fileFs, err := newFsWithEndpoints(ctx, "test189", "sub/solo.txt", baseCfg, srv.endpoints(), srv.server.Client())
	require.ErrorIs(t, err, fs.ErrorIsFile)
	require.NotNil(t, fileFs)
	assert.Equal(t, "sub", fileFs.Root())
	fileEntries, err := fileFs.List(ctx, "")
	require.NoError(t, err)
	require.Len(t, fileEntries, 1)
	assert.Equal(t, "solo.txt", fileEntries[0].Remote())

	// Non-existent file root must NOT return an error (matches fstests FsIsFileNotFound).
	missingFs, err := newFsWithEndpoints(ctx, "test189", "sub/not-found.txt", baseCfg, srv.endpoints(), srv.server.Client())
	require.NoError(t, err)
	require.NotNil(t, missingFs)
	assert.Equal(t, "sub/not-found.txt", missingFs.Root())
	_, err = missingFs.List(ctx, "")
	assert.ErrorIs(t, err, fs.ErrorDirNotFound)
	require.NoError(t, missingFs.(*Fs).Shutdown(ctx))

	// Non-existent nested root must also NOT return an error.
	deepMissingFs, err := newFsWithEndpoints(ctx, "test189", "no-such-dir/not-found.txt", baseCfg, srv.endpoints(), srv.server.Client())
	require.NoError(t, err)
	require.NotNil(t, deepMissingFs)
	require.NoError(t, deepMissingFs.(*Fs).Shutdown(ctx))
}

func TestDefaultAndCustomUserAgent(t *testing.T) {
	ctx := context.Background()

	t.Run("resolve_user_agent", func(t *testing.T) {
		assert.Equal(t, defaultUserAgent, resolveUserAgent(ctx))

		emptyCtx, emptyCI := fs.AddConfig(ctx)
		emptyCI.UserAgent = ""
		assert.Equal(t, defaultUserAgent, resolveUserAgent(emptyCtx))

		defaultCtx, defaultCI := fs.AddConfig(ctx)
		defaultCI.UserAgent = "rclone/" + fs.Version
		assert.Equal(t, defaultUserAgent, resolveUserAgent(defaultCtx))

		shortDefaultCtx, shortDefaultCI := fs.AddConfig(ctx)
		shortDefaultCI.UserAgent = "rclone/"
		assert.Equal(t, defaultUserAgent, resolveUserAgent(shortDefaultCtx))

		customCtx, customCI := fs.AddConfig(ctx)
		customCI.UserAgent = "CustomCloudClient/2.5"
		assert.Equal(t, "CustomCloudClient/2.5", resolveUserAgent(customCtx))
	})

	makeConfig := func() configmap.Simple {
		return configmap.Simple{
			"user":               "13800138000",
			"pass":               obscure.MustObscure("secret-pass"),
			"upload_chunk_size":  "100Ki",
			"upload_concurrency": "2",
			"encoding":           (encoder.Display | encoder.EncodeBackSlash | encoder.EncodeSlash | encoder.EncodeInvalidUtf8 | encoder.EncodeCtl | encoder.EncodeDot).String(),
		}
	}

	t.Run("default_browser_ua_on_auth_api_upload_and_download", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		// Pass baseClient = nil so newFsWithEndpoints uses newHTTPClient(ctx) with fshttp.Transport.SetRequestFilter.
		fsRaw, err := newFsWithEndpoints(ctx, "ua-default", "", makeConfig(), srv.endpoints(), nil)
		require.NoError(t, err)
		f := fsRaw.(*Fs)
		defer func() { _ = f.Shutdown(ctx) }()

		_, err = f.List(ctx, "")
		require.NoError(t, err)

		payload := []byte("user-agent-check-payload")
		obj, err := f.Put(ctx, bytes.NewReader(payload), testObjectInfo{remote: "ua.txt", size: int64(len(payload)), fs: f})
		require.NoError(t, err)

		rc, err := obj.Open(ctx)
		require.NoError(t, err)
		_, err = io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())

		srv.mu.Lock()
		seen := srv.seenUserAgents
		srv.mu.Unlock()

		for _, category := range []string{"auth", "api", "upload", "download"} {
			uas := seen[category]
			require.NotEmpty(t, uas, "expected at least one %s request", category)
			for i, ua := range uas {
				assert.Equal(t, defaultUserAgent, ua, "%s request #%d used unexpected User-Agent", category, i)
			}
		}
	})

	t.Run("explicit_user_agent_override_honored", func(t *testing.T) {
		srv := newMockCloud189Server(t)
		customUA := "MyExplicitRcloneUA/9.9"
		customCtx, ci := fs.AddConfig(ctx)
		ci.UserAgent = customUA

		fsRaw, err := newFsWithEndpoints(customCtx, "ua-custom", "", makeConfig(), srv.endpoints(), nil)
		require.NoError(t, err)
		f := fsRaw.(*Fs)
		defer func() { _ = f.Shutdown(ctx) }()

		_, err = f.List(customCtx, "")
		require.NoError(t, err)

		payload := []byte("custom-ua-payload")
		obj, err := f.Put(customCtx, bytes.NewReader(payload), testObjectInfo{remote: "custom-ua.txt", size: int64(len(payload)), fs: f})
		require.NoError(t, err)

		rc, err := obj.Open(customCtx)
		require.NoError(t, err)
		_, err = io.ReadAll(rc)
		require.NoError(t, err)
		require.NoError(t, rc.Close())

		srv.mu.Lock()
		seen := srv.seenUserAgents
		srv.mu.Unlock()

		for _, category := range []string{"auth", "api", "upload", "download"} {
			uas := seen[category]
			require.NotEmpty(t, uas, "expected at least one %s request", category)
			for i, ua := range uas {
				assert.Equal(t, customUA, ua, "%s request #%d did not honor explicit --user-agent", category, i)
			}
		}
	})
}

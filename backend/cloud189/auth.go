package cloud189

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rclone/rclone/backend/cloud189/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/lib/rest"
)

const (
	accountType            = "02"
	appID                  = "9317140619"
	clientTypePCLogin      = "10020"
	clientTypePC           = "TELEPC"
	clientVersion          = "7.2.4.0"
	channelID              = "web_cloud.189.cn"
	personalRootFolderID   = "-11"
	deviceIDCookieName     = "DEVICEID"
	errorCodeInvalidToken  = "UserInvalidOpenToken"
	resultSecondDeviceAuth = -133

	maxTokenRefreshRetries = 3
)

// Sentinel errors for interactive login challenges.
var (
	// ErrCaptchaRequired is returned when headless login requires an image captcha.
	ErrCaptchaRequired = errors.New("image captcha verification required; run 'rclone config' interactively or provide access_token / refresh_token")

	// ErrSecondDeviceAuth is returned when second-device SMS verification is required.
	ErrSecondDeviceAuth = errors.New("second-device SMS verification required; run 'rclone config' interactively or provide sms_code / device_id")
)

// SecondDeviceAuthError wraps ErrSecondDeviceAuth with the target mobile number.
type SecondDeviceAuthError struct {
	Mobile string
}

func (e *SecondDeviceAuthError) Error() string {
	if e.Mobile != "" {
		return fmt.Sprintf("second-device SMS verification required for %s: run 'rclone config' interactively or set sms_code / device_id", e.Mobile)
	}
	return ErrSecondDeviceAuth.Error()
}

func (e *SecondDeviceAuthError) Unwrap() error {
	return ErrSecondDeviceAuth
}

var (
	reLoginPageLt           = regexp.MustCompile(`lt = "(.+?)"`)
	reLoginPageReqID        = regexp.MustCompile(`reqId = "(.+?)"`)
	reLoginPageParamID      = regexp.MustCompile(`paramId = "(.+?)"`)
	reLoginPageCaptchaToken = regexp.MustCompile(`'captchaToken' value='(.+?)'`)
	reLoginPageEncryptURL   = regexp.MustCompile(`encryptUrl = "(.+?)"`)
)

// endpoints groups the service base URLs so unit tests can point them at httptest servers.
type endpoints struct {
	webURL    string
	authURL   string
	apiURL    string
	uploadURL string
	returnURL string
}

func defaultEndpoints() endpoints {
	return endpoints{
		webURL:    defaultWebURL,
		authURL:   defaultAuthURL,
		apiURL:    defaultAPIURL,
		uploadURL: defaultUploadURL,
		returnURL: defaultReturnURL,
	}
}

// authConfig holds credentials and device parameters used during authentication.
type authConfig struct {
	user       string
	pass       string // revealed plaintext password (in memory only)
	vcode      string
	smsCode    string
	deviceID   string
	clientSn   string
	jgOpenID   string
	userFinger string
}

// sessionState holds the active Cloud189 session keys and OAuth tokens.
// Instances are immutable once stored in authManager.session; updates must
// allocate a copy so concurrent readers holding a snapshot never observe a race.
type sessionState struct {
	loginName           string
	accessToken         string
	refreshToken        string
	sessionKey          string
	sessionSecret       string
	familySessionKey    string
	familySessionSecret string
	keepAlive           int
}

// keysFor returns the (sessionKey, sessionSecret) pair for personal or family cloud APIs.
func (s *sessionState) keysFor(isFamily bool) (string, string) {
	if s == nil {
		return "", ""
	}
	if isFamily {
		return s.familySessionKey, s.familySessionSecret
	}
	return s.sessionKey, s.sessionSecret
}

// pendingLoginState holds intermediate password-login state across interactive Config steps.
// Passwords are never stored here; only RSA-encrypted ciphertexts and session tokens are kept.
type pendingLoginState struct {
	Lt               string         `json:"lt"`
	ReqID            string         `json:"req_id"`
	ParamID          string         `json:"param_id"`
	Referer          string         `json:"referer"`
	CaptchaToken     string         `json:"captcha_token"`
	PubKeyPEM        string         `json:"pub_key_pem"`
	RSAPrefix        string         `json:"rsa_prefix"`
	RSAUsername      string         `json:"rsa_username"`
	RSAPassword      string         `json:"rsa_password"`
	SecondAuthMobile string         `json:"second_auth_mobile"`
	CaptchaFile      string         `json:"captcha_file"`
	Cookies          []*http.Cookie `json:"cookies"`
}

func encodePendingState(s *pendingLoginState) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	// Use RawURL base64 (no commas) so fs.StatePush comma replacement cannot alter the payload.
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func decodePendingState(encoded string) (*pendingLoginState, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("failed to decode login state: %w", err)
	}
	var s pendingLoginState
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("failed to unmarshal login state: %w", err)
	}
	return &s, nil
}

// authManager manages authentication, session refresh, and token persistence safely across goroutines.
type authManager struct {
	mu         sync.Mutex
	gen        uint64
	session    *sessionState
	endpoints  endpoints
	cfg        authConfig
	userAgent  string
	baseClient *http.Client
	restClient *rest.Client
	m          configmap.Mapper
}

func newAuthManager(baseClient *http.Client, ep endpoints, cfg authConfig, initial *sessionState, m configmap.Mapper) *authManager {
	ua := resolveUserAgent(context.Background())
	rc := rest.NewClient(baseClient)
	rc.SetHeader("User-Agent", ua)
	if ep.webURL != "" {
		rc.SetHeader("Referer", ep.webURL)
	}
	return &authManager{
		session:    initial,
		endpoints:  ep,
		cfg:        cfg,
		userAgent:  ua,
		baseClient: baseClient,
		restClient: rc,
		m:          m,
	}
}

func (a *authManager) applyUserAgent(ua string) {
	if ua == "" {
		ua = defaultUserAgent
	}
	a.userAgent = ua
	a.restClient.SetHeader("User-Agent", ua)
}

func (a *authManager) newLoginRESTClient(cookies []*http.Cookie) (*rest.Client, *cookiejar.Jar, error) {
	loginClient, jar, err := a.newLoginClient(cookies)
	if err != nil {
		return nil, nil, err
	}
	rc := rest.NewClient(loginClient)
	rc.SetHeader("Accept", "application/json;charset=UTF-8")
	rc.SetHeader("User-Agent", a.userAgent)
	return rc, jar, nil
}

// snapshot returns the active session and its generation counter.
func (a *authManager) snapshot() (*sessionState, uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.session, a.gen
}

func (a *authManager) ensureUserFinger() string {
	if a.cfg.userFinger == "" {
		a.cfg.userFinger = generateUserFinger()
		if a.m != nil {
			a.m.Set("user_finger", a.cfg.userFinger)
		}
	}
	return a.cfg.userFinger
}

func (a *authManager) saveDeviceID(cookies []*http.Cookie) {
	for _, ck := range cookies {
		if ck.Name == deviceIDCookieName && ck.Value != "" && ck.Value != a.cfg.deviceID {
			a.cfg.deviceID = ck.Value
			if a.m != nil {
				a.m.Set("device_id", ck.Value)
			}
			return
		}
	}
}

func (a *authManager) saveTokens(accessToken, refreshToken string) {
	if a.m != nil {
		a.m.Set("access_token", accessToken)
		if refreshToken != "" {
			a.m.Set("refresh_token", refreshToken)
		}
	}
}

// clearRefreshTokenLocked clears refreshToken using copy-on-write so existing snapshots
// remain immutable. Caller must hold a.mu.
func (a *authManager) clearRefreshTokenLocked() {
	if a.session != nil && a.session.refreshToken != "" {
		next := *a.session
		next.refreshToken = ""
		a.session = &next
		a.gen++
	}
	if a.m != nil {
		a.m.Set("refresh_token", "")
	}
}

func (a *authManager) deviceQueryParams() url.Values {
	q := url.Values{
		"returnType": {"JSON"},
	}
	if a.cfg.clientSn != "" {
		q.Set("clientSn", a.cfg.clientSn)
	}
	if a.cfg.jgOpenID != "" {
		q.Set("jgOpenId", a.cfg.jgOpenID)
	}
	return q
}

func (a *authManager) loginHeaders(lt, reqID, referer string) map[string]string {
	if referer == "" {
		referer = a.endpoints.authURL
	}
	return map[string]string{
		"*REQID":       reqID,
		"*lt":          lt,
		"*user-finger": a.ensureUserFinger(),
		"*Referer":     referer,
	}
}

func (a *authManager) newLoginClient(cookies []*http.Cookie) (*http.Client, *cookiejar.Jar, error) {
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, nil, err
	}
	authParsed, err := url.Parse(a.endpoints.authURL)
	if err == nil && a.cfg.deviceID != "" {
		ck := &http.Cookie{
			Name:  deviceIDCookieName,
			Value: a.cfg.deviceID,
			Path:  "/",
		}
		host := authParsed.Hostname()
		if host == "e.189.cn" || strings.HasSuffix(host, ".e.189.cn") {
			ck.Domain = "e.189.cn"
		}
		jar.SetCookies(authParsed, []*http.Cookie{ck})
	}
	if err == nil && len(cookies) > 0 {
		jar.SetCookies(authParsed, cookies)
	}
	c := *a.baseClient
	c.Jar = jar
	return &c, jar, nil
}

func (a *authManager) jarCookies(jar *cookiejar.Jar) []*http.Cookie {
	if jar == nil {
		return nil
	}
	u, err := url.Parse(a.endpoints.authURL)
	if err != nil {
		return nil
	}
	return jar.Cookies(u)
}

func mergeQueryValues(base url.Values, extra url.Values) url.Values {
	out := make(url.Values, len(base)+len(extra))
	for k, vals := range base {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	for k, vals := range extra {
		cp := make([]string, len(vals))
		copy(cp, vals)
		out[k] = cp
	}
	return out
}

// prepareLogin initializes a password login session: fetches lt/reqId/paramId, RSA public key,
// encrypts credentials, and checks whether an image captcha is required.
//
// When captchaBytes is non-empty, the caller must collect the captcha text from the user
// and pass it to submitLogin.
func (a *authManager) prepareLogin(ctx context.Context) (state *pendingLoginState, captchaBytes []byte, err error) {
	if a.cfg.user == "" || a.cfg.pass == "" {
		return nil, nil, errors.New("username and password are required for password login")
	}

	loginClient, jar, err := a.newLoginClient(nil)
	if err != nil {
		return nil, nil, err
	}
	rc := rest.NewClient(loginClient)
	rc.SetHeader("Accept", "application/json;charset=UTF-8")
	rc.SetHeader("User-Agent", a.userAgent)
	if a.endpoints.webURL != "" {
		rc.SetHeader("Referer", a.endpoints.webURL)
	}

	// Step 1: Fetch login portal redirect or page.
	portalOpts := rest.Opts{
		Method:  http.MethodGet,
		RootURL: a.endpoints.webURL + "/api/portal/unifyLoginForPC.action",
		Parameters: url.Values{
			"appId":      {appID},
			"clientType": {clientTypePCLogin},
			"returnURL":  {a.endpoints.returnURL},
			"timeStamp":  {strconv.FormatInt(time.Now().UTC().UnixMilli(), 10)},
		},
	}
	portalResp, err := rc.Call(ctx, &portalOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to initialize login page: %w", err)
	}
	portalBody, err := rest.ReadBody(portalResp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read login page: %w", err)
	}

	baseState, err := a.extractBaseLoginState(ctx, rc, portalResp.Request.URL, string(portalBody))
	if err != nil {
		return nil, nil, err
	}

	// Step 2: Fetch RSA public key and prefix.
	encOpts := rest.Opts{
		Method:      http.MethodPost,
		RootURL:     a.endpoints.authURL + "/api/logbox/config/encryptConf.do",
		ContentType: "application/x-www-form-urlencoded",
		Body:        strings.NewReader(url.Values{"appId": {appID}}.Encode()),
	}
	encResp, err := rc.Call(ctx, &encOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch encryption config: %w", err)
	}
	encBody, err := rest.ReadBody(encResp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read encryption config: %w", err)
	}
	var encConf api.EncryptConfResponse
	if err := json.Unmarshal(encBody, &encConf); err != nil {
		return nil, nil, fmt.Errorf("failed to parse encryption config: %w", err)
	}
	if encConf.Data.PubKey == "" {
		return nil, nil, fmt.Errorf("empty RSA public key in encryption config: %s", encConf.Msg)
	}
	pubKeyPEM := encConf.Data.PubKey
	if !strings.Contains(pubKeyPEM, "BEGIN") {
		pubKeyPEM = "-----BEGIN PUBLIC KEY-----\n" + pubKeyPEM + "\n-----END PUBLIC KEY-----"
	}

	rsaUser, err := encryptSecret(pubKeyPEM, encConf.Data.Pre, a.cfg.user)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt username: %w", err)
	}
	rsaPass, err := encryptSecret(pubKeyPEM, encConf.Data.Pre, a.cfg.pass)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to encrypt password: %w", err)
	}

	baseState.PubKeyPEM = pubKeyPEM
	baseState.RSAPrefix = encConf.Data.Pre
	baseState.RSAUsername = rsaUser
	baseState.RSAPassword = rsaPass

	// Step 3: Check whether an image captcha is required.
	captchaOpts := rest.Opts{
		Method:       http.MethodPost,
		RootURL:      a.endpoints.authURL + "/api/logbox/oauth2/needcaptcha.do",
		ContentType:  "application/x-www-form-urlencoded",
		ExtraHeaders: a.loginHeaders(baseState.Lt, baseState.ReqID, baseState.Referer),
		Body: strings.NewReader(url.Values{
			"appKey":      {appID},
			"accountType": {accountType},
			"userName":    {rsaUser},
		}.Encode()),
	}
	captchaResp, err := rc.Call(ctx, &captchaOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to check captcha requirement: %w", err)
	}
	needCaptchaBody, err := rest.ReadBody(captchaResp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read captcha check response: %w", err)
	}
	baseState.Cookies = a.jarCookies(jar)

	if strings.TrimSpace(string(needCaptchaBody)) == "0" {
		return baseState, nil, nil
	}

	// Fetch the captcha image so interactive configuration can present it.
	imgOpts := rest.Opts{
		Method:  http.MethodGet,
		RootURL: a.endpoints.authURL + "/api/logbox/oauth2/picCaptcha.do",
		Parameters: url.Values{
			"token": {baseState.CaptchaToken},
			"REQID": {baseState.ReqID},
			"rnd":   {strconv.FormatInt(time.Now().UTC().UnixMilli(), 10)},
		},
	}
	imgResp, err := rc.Call(ctx, &imgOpts)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to fetch captcha image: %w", err)
	}
	imgBytes, err := rest.ReadBody(imgResp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read captcha image: %w", err)
	}
	baseState.Cookies = a.jarCookies(jar)
	if len(imgBytes) > 20 {
		return baseState, imgBytes, nil
	}
	return baseState, nil, nil
}

func (a *authManager) extractBaseLoginState(ctx context.Context, rc *rest.Client, finalURL *url.URL, body string) (*pendingLoginState, error) {
	state, err := parseBaseFromRedirect(finalURL)
	if err == nil {
		appConfOpts := rest.Opts{
			Method:       http.MethodPost,
			RootURL:      a.endpoints.authURL + "/api/logbox/oauth2/appConf.do",
			ContentType:  "application/x-www-form-urlencoded",
			ExtraHeaders: a.loginHeaders(state.Lt, state.ReqID, state.Referer),
			Body: strings.NewReader(url.Values{
				"version": {"2.0"},
				"appKey":  {appID},
			}.Encode()),
		}
		confResp, reqErr := rc.Call(ctx, &appConfOpts)
		if reqErr != nil {
			return nil, fmt.Errorf("failed to fetch login paramId: %w", reqErr)
		}
		confBody, readErr := rest.ReadBody(confResp)
		if readErr != nil {
			return nil, fmt.Errorf("failed to read login appConf response: %w", readErr)
		}
		var appConf api.AppConfResponse
		if err := json.Unmarshal(confBody, &appConf); err != nil {
			return nil, fmt.Errorf("failed to parse login appConf response: %w", err)
		}
		if !appConf.Succeeded() || appConf.Data.ParamID == "" {
			return nil, fmt.Errorf("failed to obtain login paramId: %s", appConf.Msg)
		}
		state.ParamID = appConf.Data.ParamID
		return state, nil
	}
	return parseBaseFromPage(body, a.endpoints.authURL)
}

func parseBaseFromRedirect(finalURL *url.URL) (*pendingLoginState, error) {
	if finalURL == nil {
		return nil, errors.New("no login redirect URL")
	}
	q := finalURL.Query()
	lt := q.Get("lt")
	reqID := q.Get("reqId")
	if lt == "" || reqID == "" {
		return nil, errors.New("redirect URL missing lt or reqId")
	}
	return &pendingLoginState{
		Lt:      lt,
		ReqID:   reqID,
		Referer: finalURL.String(),
	}, nil
}

func parseBaseFromPage(body, authURL string) (*pendingLoginState, error) {
	lt, err := extractRegexGroup(body, reLoginPageLt, "lt")
	if err != nil {
		return nil, err
	}
	reqID, err := extractRegexGroup(body, reLoginPageReqID, "reqId")
	if err != nil {
		return nil, err
	}
	paramID, err := extractRegexGroup(body, reLoginPageParamID, "paramId")
	if err != nil {
		return nil, err
	}
	captchaToken := ""
	if m := reLoginPageCaptchaToken.FindStringSubmatch(body); len(m) >= 2 {
		captchaToken = m[1]
	}

	referer := authURL + "/api/logbox/separate/web/index.html?" + url.Values{
		"appId": {appID},
		"lt":    {lt},
		"reqId": {reqID},
	}.Encode()
	if m := reLoginPageEncryptURL.FindStringSubmatch(body); len(m) >= 2 && m[1] != "" {
		referer += "&encryptUrl=" + url.QueryEscape(m[1])
	}

	return &pendingLoginState{
		Lt:           lt,
		ReqID:        reqID,
		ParamID:      paramID,
		Referer:      referer,
		CaptchaToken: captchaToken,
	}, nil
}

func extractRegexGroup(body string, re *regexp.Regexp, name string) (string, error) {
	m := re.FindStringSubmatch(body)
	if len(m) < 2 || m[1] == "" {
		return "", fmt.Errorf("failed to extract %s from login page", name)
	}
	return m[1], nil
}

// submitLogin submits encrypted credentials (and optional captcha code) to loginSubmit.do.
//
// If second-device SMS verification is triggered, it sends the SMS (unless smsCode was
// preconfigured, in which case it completes verification immediately) and returns the updated
// pendingLoginState along with SecondDeviceAuthError.
func (a *authManager) submitLogin(ctx context.Context, state *pendingLoginState, vcode string) (*pendingLoginState, *sessionState, error) {
	rc, jar, err := a.newLoginRESTClient(state.Cookies)
	if err != nil {
		return nil, nil, err
	}

	form := url.Values{
		"version":      {"v2.0"},
		"apToken":      {""},
		"appKey":       {appID},
		"pageKey":      {"normal"},
		"accountType":  {accountType},
		"userName":     {state.RSAUsername},
		"password":     {state.RSAPassword},
		"epd":          {state.RSAPassword},
		"validateCode": {vcode},
		"captchaToken": {state.CaptchaToken},
		"returnUrl":    {a.endpoints.returnURL},
		"dynamicCheck": {"FALSE"},
		"clientType":   {clientTypePCLogin},
		"cb_SaveName":  {"1"},
		"isOauth2":     {"false"},
		"state":        {""},
		"paramId":      {state.ParamID},
	}

	opts := rest.Opts{
		Method:       http.MethodPost,
		RootURL:      a.endpoints.authURL + "/api/logbox/oauth2/loginSubmit.do",
		ContentType:  "application/x-www-form-urlencoded",
		ExtraHeaders: a.loginHeaders(state.Lt, state.ReqID, state.Referer),
		Body:         strings.NewReader(form.Encode()),
	}
	resp, err := rc.Call(ctx, &opts)
	if err != nil {
		return nil, nil, fmt.Errorf("login request failed: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to read login response: %w", err)
	}

	a.saveDeviceID(resp.Cookies())

	var loginResp api.LoginResponse
	if err := json.Unmarshal(body, &loginResp); err != nil {
		return nil, nil, fmt.Errorf("failed to parse login response: %w", err)
	}

	if loginResp.Result == resultSecondDeviceAuth {
		if loginResp.Mobile != "" {
			state.SecondAuthMobile = loginResp.Mobile
		}
		if state.SecondAuthMobile == "" {
			return nil, nil, errors.New("second device verification is required, but no mobile number was returned")
		}
		state.Cookies = a.jarCookies(jar)
		if a.cfg.smsCode != "" {
			sess, err := a.submitSecondAuthSMS(ctx, state, a.cfg.smsCode)
			return nil, sess, err
		}
		if err := a.sendSecondAuthSMS(ctx, state); err != nil {
			return nil, nil, err
		}
		return state, nil, &SecondDeviceAuthError{Mobile: state.SecondAuthMobile}
	}

	if loginResp.Result != 0 || loginResp.ToURL == "" {
		return nil, nil, fmt.Errorf("login failed (result=%d): %s", loginResp.Result, loginResp.Msg)
	}

	sess, err := a.exchangeRedirectURL(ctx, loginResp.ToURL)
	return nil, sess, err
}

func (a *authManager) sendSecondAuthSMS(ctx context.Context, state *pendingLoginState) error {
	rc, _, err := a.newLoginRESTClient(state.Cookies)
	if err != nil {
		return err
	}

	opts := rest.Opts{
		Method:       http.MethodPost,
		RootURL:      a.endpoints.authURL + "/api/logbox/oauth2/sendSmsCodeForSecondAuth.do",
		ContentType:  "application/x-www-form-urlencoded",
		ExtraHeaders: a.loginHeaders(state.Lt, state.ReqID, state.Referer),
		Body: strings.NewReader(url.Values{
			"mobile": {state.SecondAuthMobile},
			"appKey": {appID},
		}.Encode()),
	}
	resp, err := rc.Call(ctx, &opts)
	if err != nil {
		return fmt.Errorf("failed to send second-device verification SMS: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return fmt.Errorf("failed to read SMS response: %w", err)
	}
	var smsResp api.LoginResponse
	if err := json.Unmarshal(body, &smsResp); err != nil {
		return fmt.Errorf("failed to parse SMS response: %w", err)
	}
	if smsResp.Result != 0 {
		return fmt.Errorf("failed to send second-device verification SMS (result=%d): %s", smsResp.Result, smsResp.Msg)
	}
	return nil
}

func (a *authManager) submitSecondAuthSMS(ctx context.Context, state *pendingLoginState, smsCode string) (*sessionState, error) {
	rc, _, err := a.newLoginRESTClient(state.Cookies)
	if err != nil {
		return nil, err
	}

	epd, err := encryptSecret(state.PubKeyPEM, state.RSAPrefix, smsCode)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt SMS verification code: %w", err)
	}

	opts := rest.Opts{
		Method:       http.MethodPost,
		RootURL:      a.endpoints.authURL + "/api/logbox/oauth2/submitForSecondAuth.do",
		ContentType:  "application/x-www-form-urlencoded",
		ExtraHeaders: a.loginHeaders(state.Lt, state.ReqID, state.Referer),
		Body: strings.NewReader(url.Values{
			"mobile":      {state.SecondAuthMobile},
			"appKey":      {appID},
			"userName":    {state.RSAUsername},
			"epd":         {epd},
			"accountType": {accountType},
			"returnUrl":   {a.endpoints.returnURL},
			"isOauth2":    {"false"},
			"cb_SaveName": {"1"},
			"state":       {""},
			"paramId":     {state.ParamID},
		}.Encode()),
	}
	resp, err := rc.Call(ctx, &opts)
	if err != nil {
		return nil, fmt.Errorf("second-device verification request failed: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return nil, fmt.Errorf("failed to read second-device verification response: %w", err)
	}

	a.saveDeviceID(resp.Cookies())

	var authResp api.LoginResponse
	if err := json.Unmarshal(body, &authResp); err != nil {
		return nil, fmt.Errorf("failed to parse second-device verification response: %w", err)
	}
	if authResp.Result != 0 {
		return nil, fmt.Errorf("second-device verification failed (result=%d): %s", authResp.Result, authResp.Msg)
	}
	if authResp.ToURL == "" {
		return nil, fmt.Errorf("second-device verification returned empty redirect URL: %s", authResp.Msg)
	}
	return a.exchangeRedirectURL(ctx, authResp.ToURL)
}

func (a *authManager) exchangeRedirectURL(ctx context.Context, redirectURL string) (*sessionState, error) {
	q := mergeQueryValues(clientSuffixParams(), a.deviceQueryParams())
	q.Set("redirectURL", redirectURL)

	opts := rest.Opts{
		Method:       http.MethodPost,
		RootURL:      a.endpoints.apiURL + "/getSessionForPC.action",
		Parameters:   q,
		ExtraHeaders: map[string]string{"*X-Request-ID": uuid.NewString()},
	}
	resp, err := a.restClient.Call(ctx, &opts)
	if err != nil {
		return nil, fmt.Errorf("failed to exchange login redirect for session: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return nil, fmt.Errorf("failed to read session response: %w", err)
	}
	if apiErr := api.ParseErrorResponse(resp.StatusCode, body); apiErr != nil && apiErr.HasError() {
		return nil, fmt.Errorf("failed to exchange login redirect: %w", apiErr)
	}

	var sessResp api.AppSessionResponse
	if err := json.Unmarshal(body, &sessResp); err != nil {
		return nil, fmt.Errorf("failed to parse session response: %w", err)
	}
	if sessResp.ResCode != "" && sessResp.ResCode != "0" {
		return nil, fmt.Errorf("failed to obtain session (res_code=%s): %s", sessResp.ResCode, sessResp.ResMessage)
	}

	st := &sessionState{
		loginName:           sessResp.LoginName,
		accessToken:         sessResp.AccessToken,
		refreshToken:        sessResp.RefreshToken,
		sessionKey:          sessResp.SessionKey,
		sessionSecret:       sessResp.SessionSecret,
		familySessionKey:    sessResp.FamilySessionKey,
		familySessionSecret: sessResp.FamilySessionSecret,
		keepAlive:           sessResp.KeepAlive,
	}
	a.saveTokens(st.accessToken, st.refreshToken)
	return st, nil
}

// authenticate initializes the session using access_token, refresh_token, or password login.
func (a *authManager) authenticate(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.session != nil && a.session.accessToken != "" {
		return a.refreshSessionLocked(ctx, 0)
	}
	if a.session != nil && a.session.refreshToken != "" {
		return a.refreshTokenLocked(ctx, 0)
	}
	if a.cfg.user == "" || a.cfg.pass == "" {
		return errors.New("user and pass (or access_token / refresh_token) are required - run 'rclone config'")
	}
	return a.loginByPasswordLocked(ctx)
}

func (a *authManager) loginByPasswordLocked(ctx context.Context) error {
	state, captchaBytes, err := a.prepareLogin(ctx)
	if err != nil {
		return err
	}
	if len(captchaBytes) > 20 && a.cfg.vcode == "" {
		return ErrCaptchaRequired
	}
	_, sess, err := a.submitLogin(ctx, state, a.cfg.vcode)
	if err != nil {
		return err
	}
	a.session = sess
	a.gen++
	return nil
}

// refreshSessionLocked refreshes the sessionKey/sessionSecret using the current accessToken.
// If the accessToken has expired (UserInvalidOpenToken), it falls through to refreshTokenLocked.
func (a *authManager) refreshSessionLocked(ctx context.Context, retryDepth int) error {
	if a.session == nil {
		return errors.New("no active session to refresh")
	}
	if a.session.accessToken == "" {
		if a.session.refreshToken != "" {
			return a.refreshTokenLocked(ctx, retryDepth)
		}
		if a.cfg.user != "" && a.cfg.pass != "" {
			return a.loginByPasswordLocked(ctx)
		}
		return errors.New("session expired and no access_token, refresh_token, or credentials available")
	}

	q := mergeQueryValues(clientSuffixParams(), a.deviceQueryParams())
	q.Set("appId", appID)
	q.Set("accessToken", a.session.accessToken)

	opts := rest.Opts{
		Method:       http.MethodGet,
		RootURL:      a.endpoints.apiURL + "/getSessionForPC.action",
		Parameters:   q,
		ExtraHeaders: map[string]string{"*X-Request-ID": uuid.NewString()},
	}
	resp, err := a.restClient.Call(ctx, &opts)
	if err != nil {
		return fmt.Errorf("failed to refresh session: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return fmt.Errorf("failed to read refreshed session response: %w", err)
	}

	if apiErr := api.ParseErrorResponse(resp.StatusCode, body); apiErr != nil && apiErr.HasError() {
		if apiErr.IsCode(errorCodeInvalidToken) {
			return a.refreshTokenLocked(ctx, retryDepth)
		}
		return fmt.Errorf("failed to refresh session: %w", apiErr)
	}

	var userSess api.UserSessionResponse
	if err := json.Unmarshal(body, &userSess); err != nil {
		return fmt.Errorf("failed to parse refreshed session response: %w", err)
	}
	if userSess.ResCode != "" && userSess.ResCode != "0" {
		if userSess.ResCode.String() == errorCodeInvalidToken {
			return a.refreshTokenLocked(ctx, retryDepth)
		}
		return fmt.Errorf("failed to refresh session (res_code=%s): %s", userSess.ResCode, userSess.ResMessage)
	}

	// Copy-on-write: construct a fresh sessionState so any earlier snapshot remains immutable.
	next := *a.session
	next.loginName = userSess.LoginName
	next.sessionKey = userSess.SessionKey
	next.sessionSecret = userSess.SessionSecret
	next.familySessionKey = userSess.FamilySessionKey
	next.familySessionSecret = userSess.FamilySessionSecret
	next.keepAlive = userSess.KeepAlive
	if next != *a.session {
		a.session = &next
		a.gen++
	}
	return nil
}

// refreshTokenLocked exchanges the refreshToken for a fresh accessToken, falling back to password
// login if user and pass are configured and refresh fails.
func (a *authManager) refreshTokenLocked(ctx context.Context, retryDepth int) error {
	if retryDepth >= maxTokenRefreshRetries {
		a.clearRefreshTokenLocked()
		return errors.New("OAuth token refresh exceeded retry limit")
	}
	if a.session == nil || a.session.refreshToken == "" {
		if a.cfg.user != "" && a.cfg.pass != "" {
			return a.loginByPasswordLocked(ctx)
		}
		return errors.New("no refresh token available")
	}

	opts := rest.Opts{
		Method:      http.MethodPost,
		RootURL:     a.endpoints.authURL + "/api/oauth2/refreshToken.do",
		ContentType: "application/x-www-form-urlencoded",
		Body: strings.NewReader(url.Values{
			"clientId":     {appID},
			"refreshToken": {a.session.refreshToken},
			"grantType":    {"refresh_token"},
			"format":       {"json"},
		}.Encode()),
	}
	resp, err := a.restClient.Call(ctx, &opts)
	if err != nil {
		return fmt.Errorf("failed to refresh OAuth token: %w", err)
	}
	body, err := rest.ReadBody(resp)
	if err != nil {
		return fmt.Errorf("failed to read refreshed OAuth token response: %w", err)
	}

	var tokenResp api.RefreshTokenResponse
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return fmt.Errorf("failed to parse refreshed OAuth token response: %w", err)
	}
	if tokenResp.HasError() {
		refreshErr := fmt.Errorf("%w (result=%d): %s", api.ErrRefreshTokenFailed, tokenResp.Result, tokenResp.Msg)
		a.clearRefreshTokenLocked()
		if a.cfg.user != "" && a.cfg.pass != "" {
			fs.Debugf("cloud189", "OAuth token refresh failed (%v); falling back to password login", refreshErr)
			return a.loginByPasswordLocked(ctx)
		}
		return refreshErr
	}

	// Copy-on-write: construct a fresh sessionState so any earlier snapshot remains immutable.
	next := *a.session
	next.accessToken = tokenResp.AccessToken
	if tokenResp.RefreshToken != "" {
		next.refreshToken = tokenResp.RefreshToken
	}
	if next != *a.session {
		a.session = &next
		a.gen++
	}
	a.saveTokens(next.accessToken, next.refreshToken)
	return a.refreshSessionLocked(ctx, retryDepth+1)
}

// ensureSessionRefreshed coordinates concurrent session refreshes across transfer goroutines.
// If another goroutine already refreshed the session past staleGen, it returns immediately.
func (a *authManager) ensureSessionRefreshed(ctx context.Context, staleGen uint64) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.gen != staleGen && a.session != nil {
		return nil
	}
	return a.refreshSessionLocked(ctx, 0)
}

// keepAlive sends a session keep-alive ping to Cloud189.
func (a *authManager) keepAlive(ctx context.Context) error {
	sess, _ := a.snapshot()
	if sess == nil {
		return nil
	}
	_, err := a.signedSimpleGet(ctx, a.endpoints.apiURL+"/keepUserSession.action", nil, false)
	return err
}

// signedSimpleGet executes a signed GET request with automatic single-retry session refresh.
func (a *authManager) signedSimpleGet(ctx context.Context, rawURL string, extraQuery url.Values, isFamily bool) (*http.Response, error) {
	for range 2 {
		sess, gen := a.snapshot()
		sessionKey, sessionSecret := sess.keysFor(isFamily)
		if sessionKey == "" || len(sessionSecret) < 16 {
			if err := a.ensureSessionRefreshed(ctx, gen); err != nil {
				return nil, err
			}
			continue
		}
		q := mergeQueryValues(clientSuffixParams(), extraQuery)
		gmtDate := time.Now().UTC().Format(http.TimeFormat)
		sig, err := signHMACSHA1(sessionSecret, sessionKey, http.MethodGet, rawURL, gmtDate, "")
		if err != nil {
			return nil, err
		}
		opts := rest.Opts{
			Method:     http.MethodGet,
			RootURL:    rawURL,
			Parameters: q,
			ExtraHeaders: map[string]string{
				"*Date":         gmtDate,
				"*SessionKey":   sessionKey,
				"*X-Request-ID": uuid.NewString(),
				"*Signature":    sig,
			},
		}
		resp, err := a.restClient.Call(ctx, &opts)
		if err != nil {
			return nil, err
		}
		body, err := rest.ReadBody(resp)
		if err != nil {
			return nil, err
		}
		if isSessionExpiredBody(resp.StatusCode, body) {
			if err := a.ensureSessionRefreshed(ctx, gen); err != nil {
				return nil, err
			}
			continue
		}
		if apiErr := api.ParseErrorResponse(resp.StatusCode, body); apiErr != nil && apiErr.HasError() {
			return resp, apiErr
		}
		return resp, nil
	}
	return nil, errors.New("session expired after retry")
}

// isSessionExpiredBody reports whether an HTTP response body indicates an expired Cloud189 session.
func isSessionExpiredBody(statusCode int, body []byte) bool {
	if statusCode == http.StatusUnauthorized {
		return true
	}
	if apiErr := api.ParseErrorResponse(statusCode, body); apiErr != nil && apiErr.HasError() {
		if apiErr.IsCode("InvalidSessionKey") || apiErr.IsCode(errorCodeInvalidToken) {
			return true
		}
		msg := apiErr.Error()
		if strings.Contains(msg, "InvalidSessionKey") || strings.Contains(msg, "userSessionBO is null") {
			return true
		}
	}
	if statusCode >= 400 && bytes.Contains(body, []byte("userSessionBO is null")) {
		return true
	}
	return false
}

// startKeepAlive starts a background keep-alive loop that stops when ctx is canceled.
func (f *Fs) startKeepAlive() {
	interval := 5 * time.Minute
	if f.keepAliveInterval > 0 {
		interval = f.keepAliveInterval
	}
	f.keepAliveStop = make(chan struct{})
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-f.keepAliveStop:
				return
			case <-ticker.C:
				ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
				if err := f.auth.keepAlive(ctx); err != nil {
					fs.Debugf(f, "keep-alive failed: %v", err)
				}
				cancel()
			}
		}
	}()
}

// Shutdown stops the background session keep-alive loop.
func (f *Fs) Shutdown(ctx context.Context) error {
	f.keepAliveOnce.Do(func() {
		if f.keepAliveStop != nil {
			close(f.keepAliveStop)
		}
	})
	return nil
}

// Config implements the interactive rclone config wizard for Cloud189, guiding the user
// through password authentication including image captcha and SMS second-device verification.
func Config(ctx context.Context, name string, m configmap.Mapper, configIn fs.ConfigIn) (*fs.ConfigOut, error) {
	switch configIn.State {
	case "":
		accessToken, _ := m.Get("access_token")
		refreshToken, _ := m.Get("refresh_token")
		if accessToken != "" || refreshToken != "" {
			return fs.ConfigConfirm("reauth_confirm", false, "config_reauth", "Access or refresh token is already configured. Re-authenticate with username and password?")
		}
		user, _ := m.Get("user")
		pass, _ := m.Get("pass")
		if user == "" || pass == "" {
			return nil, errors.New("either user and pass, or access_token / refresh_token, must be configured")
		}
		return fs.ConfigGoto("login")

	case "reauth_confirm":
		if configIn.Result == "false" {
			return nil, nil
		}
		m.Set("access_token", "")
		m.Set("refresh_token", "")
		return fs.ConfigGoto("login")

	case "login":
		return configStartLogin(ctx, m)

	case "verify_captcha":
		newState, encoded := fs.StatePop(configIn.State)
		if newState != "" {
			return nil, fmt.Errorf("unexpected config state %q", configIn.State)
		}
		state, err := decodePendingState(encoded)
		if err != nil {
			return nil, err
		}
		if state.CaptchaFile != "" {
			defer func() {
				_ = os.Remove(state.CaptchaFile)
			}()
		}
		return configFinishLogin(ctx, m, state, strings.TrimSpace(configIn.Result))

	case "verify_sms":
		newState, encoded := fs.StatePop(configIn.State)
		if newState != "" {
			return nil, fmt.Errorf("unexpected config state %q", configIn.State)
		}
		state, err := decodePendingState(encoded)
		if err != nil {
			return nil, err
		}
		am := newConfigAuthManager(ctx, m)
		if _, err := am.submitSecondAuthSMS(ctx, state, strings.TrimSpace(configIn.Result)); err != nil {
			return nil, err
		}
		return nil, nil
	}
	return nil, fmt.Errorf("unknown config state %q", configIn.State)
}

func newConfigAuthManager(ctx context.Context, m configmap.Mapper) *authManager {
	ep := defaultEndpoints()
	user, _ := m.Get("user")
	obscuredPass, _ := m.Get("pass")
	pass := ""
	if obscuredPass != "" {
		if revealed, err := obscure.Reveal(obscuredPass); err == nil {
			pass = revealed
		} else {
			pass = obscuredPass
		}
	}
	vcode, _ := m.Get("vcode")
	smsCode, _ := m.Get("sms_code")
	deviceID, _ := m.Get("device_id")
	clientSn, _ := m.Get("client_sn")
	jgOpenID, _ := m.Get("jg_open_id")
	userFinger, _ := m.Get("user_finger")
	am := newAuthManager(newHTTPClient(ctx), ep, authConfig{
		user:       user,
		pass:       pass,
		vcode:      vcode,
		smsCode:    smsCode,
		deviceID:   deviceID,
		clientSn:   clientSn,
		jgOpenID:   jgOpenID,
		userFinger: userFinger,
	}, nil, m)
	am.applyUserAgent(resolveUserAgent(ctx))
	return am
}

func configStartLogin(ctx context.Context, m configmap.Mapper) (*fs.ConfigOut, error) {
	am := newConfigAuthManager(ctx, m)
	state, captchaBytes, err := am.prepareLogin(ctx)
	if err != nil {
		return nil, err
	}
	if len(captchaBytes) > 20 && am.cfg.vcode == "" {
		return promptForCaptcha(state, captchaBytes)
	}
	return configFinishLogin(ctx, m, state, am.cfg.vcode)
}

func configFinishLogin(ctx context.Context, m configmap.Mapper, state *pendingLoginState, vcode string) (*fs.ConfigOut, error) {
	am := newConfigAuthManager(ctx, m)
	nextState, _, err := am.submitLogin(ctx, state, vcode)
	if err != nil {
		var smsErr *SecondDeviceAuthError
		if errors.As(err, &smsErr) && nextState != nil {
			return promptForSMS(nextState)
		}
		return nil, err
	}
	return nil, nil
}

func promptForCaptcha(state *pendingLoginState, imgBytes []byte) (*fs.ConfigOut, error) {
	tmpFile, err := os.CreateTemp("", "rclone-cloud189-captcha-*.png")
	if err != nil {
		return nil, fmt.Errorf("failed to save captcha image: %w", err)
	}
	tmpPath := tmpFile.Name()
	if _, err := tmpFile.Write(imgBytes); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to write captcha image: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, fmt.Errorf("failed to close captcha image file: %w", err)
	}
	state.CaptchaFile = tmpPath
	encoded, err := encodePendingState(state)
	if err != nil {
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return fs.ConfigInput(
		fs.StatePush("verify_captcha", encoded),
		"config_vcode",
		fmt.Sprintf("Image captcha verification is required.\n\nThe captcha image has been saved to:\n  %s\n\nOpen this image file and enter the verification code (the temporary file will be deleted automatically).", tmpPath),
	)
}

func promptForSMS(state *pendingLoginState) (*fs.ConfigOut, error) {
	encoded, err := encodePendingState(state)
	if err != nil {
		return nil, err
	}
	return fs.ConfigInput(
		fs.StatePush("verify_sms", encoded),
		"config_sms_code",
		fmt.Sprintf("Second-device SMS verification is required.\n\nA verification code has been sent to %s.\nEnter the SMS code to finish logging in.", state.SecondAuthMobile),
	)
}

package yun139

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	cryptorand "crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/configstruct"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/rclone/rclone/fs/fshttp"
	"github.com/rclone/rclone/lib/rest"
)

// Config keys which are written back to the config while the backend runs
const (
	optAuthorization = "authorization"
	optSMSCode       = "sms_code"
	optMailCookies   = "mail_cookies"
	optUserDomainID  = "user_domain_id"
)

// refreshWindow is how long before its expiry the authorization is
// renewed. The token refresh is cheap and the service may refuse a
// token which is about to run out.
const refreshWindow = 15 * 24 * time.Hour

// renewGracePeriod is how long a forced renewal which failed isn't
// tried again: when requests fail in parallel because of the same
// rejected token, the first one renews it and the others would only
// repeat that failure
const renewGracePeriod = time.Minute

// Errors returned while logging in
var (
	errAuthorizationInvalid = errors.New("yun139: authorization is invalid")

	// ErrSMSCodeRequired is returned when 139 Mail wants the login to
	// be confirmed with a code sent by SMS. The code has been sent to
	// the phone of the account and has to be passed in the sms_code
	// option, or at the prompt of "rclone config".
	ErrSMSCodeRequired = errors.New("yun139: SMS verification code required")

	// errSMSCodeRejected is returned when 139 Mail didn't accept the
	// SMS code it was given, so that the config can ask for it again
	errSMSCodeRejected = errors.New("yun139: 139 Mail didn't accept the SMS verification code")
)

// Constants of the login protocol as used by the official clients
const (
	// mailPublicKey is the RSA key 139 Mail expects the login name to
	// be encrypted with
	mailPublicKey = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAnsOHTFtwW5rq/8gGhPlM5Z3RPdeN/d+FYIHb5JmcfBOCozXuT8c+0anvxtkjzghixwNlnmBuhN8OYfS789YuH/qReQbHC7OdlisLildNWPHRNUYcPa0W3lXSG3+81CXK7FDXPvXo5ubw2GqVbIsccMarI1dyfXdi4ITiCXvmM9wYBdUs9yXtoorhlpyYUI2GV8HNsQjWK9P5QZHT3ox5Qy+mjRmvv6RUFJLPOMkOS/pGZ0DwC1ypFZBxstW0/ftVupdOmGWvW7J2/e3dq3A/UvIkC4YUY/diL1wighJx1G9MiRROISjNMvNyUDSTqPJy516+l3sgHEbc067QIJx2NQIDAQAB"

	// mailClientID is the client the login form identifies itself as
	mailClientID = "1003"

	// user agents of the official clients, which the login endpoints expect
	browserUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0"
	mailUserAgent    = "okhttp/4.12.0"
	userAPIUserAgent = "okhttp/3.12.2"
)

// Keys of the two AES layers of the third party login, as embedded in
// the official mobile client
var (
	loginKey1 = mustHex("73634235495062495331515373756c734e7253306c673d3d") // AES-192-CBC, carries the request and the reply
	loginKey2 = mustHex("7150714477323633586746674c337538")                 // AES-128-ECB, wraps the payload of the reply
)

// mustHex decodes a hex string, panicking if it is malformed
func mustHex(s string) []byte {
	key, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return key
}

// userAgentKey is the context key of the user agent of a login request
type userAgentKey struct{}

// withUserAgent returns a context which makes the login client send
// the user agent ua
func withUserAgent(ctx context.Context, ua string) context.Context {
	return context.WithValue(ctx, userAgentKey{}, ua)
}

// authorization is the parsed form of the Basic credentials the API
// expects: base64(clientType:account:token). The token is a "|"
// separated string whose fourth field is the expiry as unix
// milliseconds.
type authorization struct {
	clientType string
	account    string
	token      string
	expiry     time.Time // zero when the token doesn't declare one
}

// encode returns the credentials as they are sent, without the "Basic " prefix
func (a authorization) encode() string {
	return base64.StdEncoding.EncodeToString([]byte(a.clientType + ":" + a.account + ":" + a.token))
}

// tokenExpiry returns the expiry a token declares, or the zero time
func tokenExpiry(token string) time.Time {
	fields := strings.Split(token, "|")
	if len(fields) < 4 {
		return time.Time{}
	}
	ms, err := strconv.ParseInt(fields[3], 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.UnixMilli(ms)
}

// decodeBase64 decodes the standard, URL-safe, padded and unpadded
// variants of base64, so that a token can be pasted as it turns up in
// browser development tools
func decodeBase64(s string) ([]byte, error) {
	encodings := []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	}
	var err error
	for _, encoding := range encodings {
		var decoded []byte
		decoded, err = encoding.DecodeString(s)
		if err == nil {
			return decoded, nil
		}
	}
	return nil, err
}

// parseAuthorization parses the credentials in auth. A leading
// "Basic " is tolerated.
func parseAuthorization(auth string) (a authorization, err error) {
	auth = strings.TrimSpace(auth)
	if strings.HasPrefix(strings.ToLower(auth), "basic ") {
		auth = strings.TrimSpace(auth[len("basic "):])
	}
	if auth == "" {
		return a, fmt.Errorf("%w: it is empty", errAuthorizationInvalid)
	}
	raw, err := decodeBase64(auth)
	if err != nil {
		return a, fmt.Errorf("%w: not base64: %w", errAuthorizationInvalid, err)
	}
	fields := strings.SplitN(string(raw), ":", 3)
	if len(fields) != 3 || fields[0] == "" || fields[1] == "" || fields[2] == "" {
		return a, fmt.Errorf("%w: expected client:account:token", errAuthorizationInvalid)
	}
	a.clientType, a.account, a.token = fields[0], fields[1], fields[2]
	a.expiry = tokenExpiry(a.token)
	return a, nil
}

// ------------------------------------------------------------
// Cookies

// cookieJar holds the cookies of a site in the order they were set,
// as they are sent in a Cookie header. Only names and values are
// kept: the jar just carries the cookies 139 Mail sets while an
// account logs in.
type cookieJar struct {
	cookies []http.Cookie
}

// parseCookieHeader returns the cookies of a Cookie header
func parseCookieHeader(header string) cookieJar {
	var jar cookieJar
	if strings.TrimSpace(header) == "" {
		return jar
	}
	req := &http.Request{Header: make(http.Header)}
	req.Header.Add("Cookie", header)
	for _, c := range req.Cookies() {
		if c.Name != "" {
			jar.cookies = append(jar.cookies, http.Cookie{Name: c.Name, Value: c.Value})
		}
	}
	return jar
}

// header returns the cookies as a Cookie header value
func (j cookieJar) header() string {
	parts := make([]string, 0, len(j.cookies))
	for i := range j.cookies {
		parts = append(parts, j.cookies[i].Name+"="+j.cookies[i].Value)
	}
	return strings.Join(parts, "; ")
}

// get returns the value of the cookie name, or "" if there is none
func (j cookieJar) get(name string) string {
	for i := range j.cookies {
		if j.cookies[i].Name == name {
			return j.cookies[i].Value
		}
	}
	return ""
}

// set adds a cookie or replaces the one with the same name
func (j *cookieJar) set(name, value string) {
	for i := range j.cookies {
		if j.cookies[i].Name == name {
			j.cookies[i].Value = value
			return
		}
	}
	j.cookies = append(j.cookies, http.Cookie{Name: name, Value: value})
}

// remove drops the cookie name
func (j *cookieJar) remove(name string) {
	for i := range j.cookies {
		if j.cookies[i].Name == name {
			j.cookies = append(j.cookies[:i], j.cookies[i+1:]...)
			return
		}
	}
}

// merge adds or replaces the cookies set by resp, dropping the ones
// which have expired
func (j *cookieJar) merge(resp *http.Response) {
	now := time.Now()
	for _, c := range resp.Cookies() {
		switch {
		case c.Name == "":
			// Ignore unnamed cookies
		case c.MaxAge < 0 || (!c.Expires.IsZero() && c.Expires.Before(now)):
			j.remove(c.Name)
		default:
			j.set(c.Name, c.Value)
		}
	}
}

// saveCookies persists the 139 Mail cookies so that the next login
// finds the same device context as the previous one
//
// Call with renewMu held
func (f *Fs) saveCookies() {
	header := f.cookies.header()
	if header == f.opt.MailCookies {
		return
	}
	f.opt.MailCookies = header
	f.m.Set(optMailCookies, header)
}

// ------------------------------------------------------------
// Token state

// token returns the current Basic credentials, without the "Basic "
// prefix, and the account they belong to
func (f *Fs) token() (auth, account string) {
	f.tokenMu.RLock()
	defer f.tokenMu.RUnlock()
	return f.authorization, f.account
}

// domainID returns the ID of the user domain, needed for the disk quota
func (f *Fs) domainID() string {
	f.tokenMu.RLock()
	defer f.tokenMu.RUnlock()
	return f.userDomainID
}

// tokenGeneration returns how many times the authorization has been
// renewed. A request which was rejected can tell whether the
// credentials have been renewed since it was sent.
func (f *Fs) tokenGeneration() uint64 {
	f.tokenMu.RLock()
	defer f.tokenMu.RUnlock()
	return f.generation
}

// setAuthorization installs auth as the current credentials and
// saves them, so that the next run doesn't have to log in
func (f *Fs) setAuthorization(auth authorization, userDomainID string) {
	f.tokenMu.Lock()
	f.authorization = auth.encode()
	f.account = auth.account
	f.expiry = auth.expiry
	if userDomainID != "" {
		f.userDomainID = userDomainID
		f.opt.UserDomainID = userDomainID
	}
	f.generation++
	f.renewErr = nil
	f.opt.Authorization = f.authorization
	f.tokenMu.Unlock()

	f.m.Set(optAuthorization, f.authorization)
	if userDomainID != "" {
		f.m.Set(optUserDomainID, userDomainID)
	}
}

// ensureAuthorization makes sure usable credentials are available,
// refreshing or re-establishing them when needed.
//
// If force is set the credentials are renewed even though they may
// still be valid, which is what a request rejected with an
// authorization error calls for. seen is the generation of the
// authorization (see tokenGeneration) when the rejected request was sent:
// credentials which have been renewed since are good enough.
func (f *Fs) ensureAuthorization(ctx context.Context, force bool, seen uint64) error {
	f.renewMu.Lock()
	defer f.renewMu.Unlock()

	var refreshErr error // why the token couldn't be renewed
	auth, _ := f.token()
	if auth != "" {
		f.tokenMu.RLock()
		expiry, generation := f.expiry, f.generation
		renewFailedAt, renewErr := f.renewFailedAt, f.renewErr
		f.tokenMu.RUnlock()
		switch {
		case !force:
			// Renew ahead of the expiry. A token which doesn't declare
			// when it expires is left alone until the service rejects it.
			if expiry.IsZero() || time.Until(expiry) > refreshWindow {
				return nil
			}
		case generation != seen:
			// Renewed since the request went out
			return nil
		case renewErr != nil && time.Since(renewFailedAt) < renewGracePeriod:
			// A forced renewal has just failed, which won't have changed
			return renewErr
		}
		current, err := parseAuthorization(auth)
		if err == nil {
			usable := current.expiry.IsZero() || time.Now().Before(current.expiry)
			renewed, err := f.refreshAuthorization(ctx, current)
			if err != nil {
				refreshErr = err
				fs.Debugf(f, "Couldn't refresh authorization: %v", err)
				if !force && usable {
					// The token is still good: carry on with it until
					// the service says otherwise
					return nil
				}
			} else {
				fs.Debugf(f, "Authorization refreshed")
				f.setAuthorization(renewed, "")
				return nil
			}
		}
	}

	fs.Debugf(f, "Logging in")
	renewed, userDomainID, err := f.login(ctx)
	if err != nil {
		if auth != "" {
			err = fmt.Errorf("yun139: authorization is no longer valid and logging in again failed: %w", err)
			if refreshErr != nil {
				err = fmt.Errorf("%w (the token couldn't be refreshed: %v)", err, refreshErr)
			}
		}
		if ctx.Err() == nil {
			// Don't try again in a hurry
			f.tokenMu.Lock()
			f.renewFailedAt, f.renewErr = time.Now(), err
			f.tokenMu.Unlock()
		}
		return err
	}
	fs.Debugf(f, "Logged in")
	f.setAuthorization(renewed, userDomainID)
	return nil
}

// refreshAuthorization exchanges a token which is about to expire for
// a new one
func (f *Fs) refreshAuthorization(ctx context.Context, a authorization) (authorization, error) {
	body, err := xml.Marshal(api.TokenRefreshRequest{
		Token:      a.token,
		Account:    a.account,
		ClientType: "656",
	})
	if err != nil {
		return a, fmt.Errorf("yun139: failed to marshal token refresh request: %w", err)
	}
	var resp api.TokenRefreshResponse
	err = f.xmlCall(ctx, f.ep.tokenRefresh, "application/xml", body, &resp)
	if err != nil {
		return a, fmt.Errorf("yun139: token refresh failed: %w", err)
	}
	if resp.Return != "0" || resp.Token == "" {
		return a, fmt.Errorf("yun139: token refresh failed: return=%q desc=%q", resp.Return, resp.Desc)
	}
	a.token = resp.Token
	a.expiry = tokenExpiry(a.token)
	return a, nil
}

// xmlCall posts an XML document and decodes the XML reply
func (f *Fs) xmlCall(ctx context.Context, url string, contentType string, body []byte, out any) (err error) {
	bodyLen := int64(len(body))
	var resp *http.Response
	err = f.pacer.Call(func() (bool, error) {
		opts := rest.Opts{
			Method:        "POST",
			RootURL:       url,
			Body:          bytes.NewReader(body),
			ContentLength: &bodyLen,
			ContentType:   contentType,
		}
		var callErr error
		resp, callErr = f.srv.Call(ctx, &opts)
		return f.shouldRetry(ctx, resp, callErr)
	})
	if err != nil {
		return err
	}
	return rest.DecodeXML(resp, out)
}

// maskPhone hides most of a phone number, for messages and logs
func maskPhone(phone string) string {
	runes := []rune(phone)
	if len(runes) < 7 {
		return phone
	}
	return string(runes[:3]) + "****" + string(runes[len(runes)-4:])
}

// ------------------------------------------------------------
// Login

// login establishes a new authorization. It prefers the 139 Mail
// cookies of a previous login, which don't need the password and are
// less likely to trip the risk control of the mail service.
//
// Call with renewMu held
func (f *Fs) login(ctx context.Context) (authorization, string, error) {
	var (
		auth         authorization
		userDomainID string
		err          error
		cookieErr    error
	)
	sid, rmkey := f.cookies.get("Os_SSo_Sid"), f.cookies.get("RMKEY")
	if sid != "" && rmkey != "" {
		fs.Debugf(f, "Logging in with the saved 139 Mail cookies")
		auth, userDomainID, cookieErr = f.loginWithSession(ctx, sid, rmkey)
		if cookieErr == nil {
			return auth, userDomainID, nil
		}
		fs.Debugf(f, "Login with cookies failed: %v", cookieErr)
	}

	password := ""
	if f.opt.Pass != "" {
		var err error
		password, err = obscure.Reveal(f.opt.Pass)
		if err != nil {
			return authorization{}, "", fmt.Errorf("yun139: failed to decrypt password: %w", err)
		}
	}
	if f.opt.User == "" || password == "" {
		err = errors.New("yun139: no user and pass to log in with: supply an authorization, or a user and pass, in the config")
		if cookieErr != nil {
			err = fmt.Errorf("%w (login with the saved cookies failed: %v)", err, cookieErr)
		}
		return authorization{}, "", err
	}
	fs.Debugf(f, "Logging in with username and password")
	sid, err = f.passwordLogin(ctx, password)
	if err != nil {
		return authorization{}, "", err
	}
	rmkey = f.cookies.get("RMKEY")
	if rmkey == "" {
		return authorization{}, "", errors.New("yun139: 139 Mail login didn't set the RMKEY cookie")
	}
	return f.loginWithSession(ctx, sid, rmkey)
}

// loginWithSession turns a 139 Mail session into an authorization
func (f *Fs) loginWithSession(ctx context.Context, sid, rmkey string) (authorization, string, error) {
	artifact, err := f.getArtifact(ctx, sid, rmkey)
	if err != nil {
		return authorization{}, "", err
	}
	auth, userDomainID, err := f.thirdPartyLogin(ctx, artifact)
	if err != nil {
		return authorization{}, "", err
	}
	f.saveCookies()
	return auth, userDomainID, nil
}

// sha1Hex returns the lower case hex SHA1 digest of s. 139 Mail
// derives the password it expects from the real password this way.
func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// cguid returns the request ID the mail endpoints expect: the
// current time in milliseconds
func cguid() string {
	return strconv.FormatInt(time.Now().UnixMilli(), 10)
}

// xmlEscape escapes the text of an XML element
func xmlEscape(s string) string {
	var out bytes.Buffer
	_ = xml.EscapeText(&out, []byte(s))
	return out.String()
}

// xmlField is one string element of a 139 Mail XML document
type xmlField struct {
	name  string
	value string
}

// xmlObject returns the XML document the 139 Mail endpoints expect
func xmlObject(fields ...xmlField) string {
	var out strings.Builder
	out.WriteString("<object>")
	for _, field := range fields {
		out.WriteString(`<string name="`)
		out.WriteString(xmlEscape(field.name))
		out.WriteString(`">`)
		out.WriteString(xmlEscape(field.value))
		out.WriteString("</string>")
	}
	out.WriteString("</object>")
	return out.String()
}

// encryptMailLoginName encrypts the account the way the 139 Mail
// login form does
func encryptMailLoginName(account string) (string, error) {
	der, err := base64.StdEncoding.DecodeString(mailPublicKey)
	if err != nil {
		return "", fmt.Errorf("yun139: decode mail public key: %w", err)
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", fmt.Errorf("yun139: parse mail public key: %w", err)
	}
	publicKey, ok := parsed.(*rsa.PublicKey)
	if !ok {
		return "", errors.New("yun139: mail public key is not an RSA key")
	}
	encrypted, err := rsa.EncryptPKCS1v15(cryptorand.Reader, publicKey, []byte(account))
	if err != nil {
		return "", fmt.Errorf("yun139: encrypt mail login name: %w", err)
	}
	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// mailResponse is the reply of the JSON endpoints of 139 Mail
type mailResponse struct {
	Code    string `json:"code"`
	Summary string `json:"summary"`
	Var     struct {
		LoginSuccessURL string `json:"loginSuccessUrl"`
		Artifact        string `json:"artifact"`
	} `json:"var"`
}

// mailFieldPattern returns the regular expression reading the field
// name out of a JavaScript style object
func mailFieldPattern(name string) *regexp.Regexp {
	return regexp.MustCompile(`['"]?` + regexp.QuoteMeta(name) + `['"]?\s*:\s*['"]([^'"]*)['"]`)
}

var (
	mailCodePattern            = mailFieldPattern("code")
	mailSummaryPattern         = mailFieldPattern("summary")
	mailLoginSuccessURLPattern = mailFieldPattern("loginSuccessUrl")
	mailArtifactPattern        = mailFieldPattern("artifact")
)

// parseMailResponse decodes a reply of 139 Mail. The service doesn't
// always answer with strict JSON, so fall back to reading the fields
// with regular expressions.
func parseMailResponse(body []byte) (resp mailResponse) {
	if json.Unmarshal(body, &resp) == nil &&
		(resp.Code != "" || resp.Var.LoginSuccessURL != "" || resp.Var.Artifact != "") {
		return resp
	}
	resp = mailResponse{}
	find := func(pattern *regexp.Regexp) string {
		if match := pattern.FindSubmatch(body); len(match) == 2 {
			return string(match[1])
		}
		return ""
	}
	resp.Code = find(mailCodePattern)
	resp.Summary = find(mailSummaryPattern)
	resp.Var.LoginSuccessURL = find(mailLoginSuccessURLPattern)
	resp.Var.Artifact = find(mailArtifactPattern)
	return resp
}

// postMail sends body to a 139 Mail endpoint with the cookies of the
// jar and returns the decoded reply. The request isn't retried, so
// that an SMS is never requested more than once.
//
// Call with renewMu held
func (f *Fs) postMail(ctx context.Context, endpoint, contentType, body string) (resp mailResponse, err error) {
	var httpResp *http.Response
	err = f.pacer.CallNoRetry(func() (bool, error) {
		opts := rest.Opts{
			Method:       "POST",
			RootURL:      endpoint,
			Body:         strings.NewReader(body),
			ContentType:  contentType,
			ExtraHeaders: map[string]string{"Cookie": f.cookies.header()},
		}
		var callErr error
		httpResp, callErr = f.loginSrv.Call(ctx, &opts)
		return f.shouldRetry(ctx, httpResp, callErr)
	})
	if httpResp != nil {
		f.cookies.merge(httpResp)
	}
	if err != nil {
		return resp, fmt.Errorf("yun139: 139 Mail request failed: %w", err)
	}
	raw, err := rest.ReadBody(httpResp)
	if err != nil {
		return resp, fmt.Errorf("yun139: 139 Mail sent a malformed reply: %w", err)
	}
	resp = parseMailResponse(raw)
	if resp.Code == "" {
		return resp, fmt.Errorf("yun139: 139 Mail sent an unexpected reply: %s", snippet(raw))
	}
	return resp, nil
}

// snippet returns the start of body for an error message
func snippet(body []byte) string {
	text := strings.TrimSpace(string(body))
	if len(text) > 200 {
		text = text[:200] + "..."
	}
	if text == "" {
		return "(empty)"
	}
	return text
}

// smsSceneForRisk returns the scene the SMS has to be requested with
// for a risk control code, and whether the code can be dealt with by
// SMS at all.
func smsSceneForRisk(riskCode string) (scene int, ok bool) {
	switch riskCode {
	case "S025", "S035":
		return 1, true
	case "PML401010062":
		return 2, true
	case "MW0016":
		return 4, true
	}
	return 0, false
}

// mailXMLContentType is the content type of the XML requests to 139 Mail
const mailXMLContentType = "application/xml; charset=utf-8"

// sendSMSCode asks 139 Mail to send a verification code to the phone
// of the account
func (f *Fs) sendSMSCode(ctx context.Context, scene int) error {
	loginName, err := encryptMailLoginName(f.opt.User)
	if err != nil {
		return err
	}
	body := xmlObject(
		xmlField{"loginName", loginName},
		xmlField{"fv", "4"},
		xmlField{"clientId", mailClientID},
		xmlField{"eMode", "1"},
		xmlField{"loginFailureUrl", ""},
		xmlField{"loginSuccessUrl", ""},
		xmlField{"verifyCode", ""},
		xmlField{"version", "1.0"},
		xmlField{"scene", strconv.Itoa(scene)},
	)
	endpoint := f.ep.mailSMS + "?func=" + url.QueryEscape("login:sendSmsCodeByScene") + "&cguid=" + cguid()
	resp, err := f.postMail(withUserAgent(ctx, mailUserAgent), endpoint, mailXMLContentType, body)
	if err != nil {
		return fmt.Errorf("yun139: failed to request 139 Mail SMS verification code: %w", err)
	}
	switch resp.Code {
	case "S_OK":
		fs.Debugf(f, "139 Mail sent an SMS verification code")
		return nil
	case "PML401010021", "PML401010022":
		return errors.New("yun139: 139 Mail requires a picture verification before it sends an SMS code: log in at https://mail.10086.cn in a browser, solve the puzzle, then try again")
	case "PML404010001":
		return errors.New("yun139: 139 Mail was asked for SMS verification codes too often: wait a while and try again")
	case "PML401010002":
		return errors.New("yun139: 139 Mail rejected the request for an SMS verification code")
	}
	return fmt.Errorf("yun139: 139 Mail failed to send SMS verification code: code=%s summary=%s", resp.Code, resp.Summary)
}

// verifySMSCode confirms the login with the code sent by SMS and
// returns the 139 Mail session ID
func (f *Fs) verifySMSCode(ctx context.Context, riskCode, code string) (sid string, err error) {
	_, ok := smsSceneForRisk(riskCode)
	if !ok {
		return "", fmt.Errorf("yun139: 139 Mail risk control code %s can't be handled by SMS", riskCode)
	}
	loginName, err := encryptMailLoginName(f.opt.User)
	if err != nil {
		return "", err
	}
	fields := []xmlField{
		{"clientId", mailClientID},
		{"version", "4"},
		{"loginType", "0"},
		{"authType", "2"},
		{"loginName", loginName},
		{"eMode", "1"},
		{"loginPassword", sha1Hex("fetion.com.cn:" + code)},
		{"createAutoLoginSecretKey", "1"},
		{"verifyCode", ""},
		{"verifyAgentId", ""},
		{"reqFrom", "3"},
		{"needWCookie", "1"},
	}
	if riskCode == "MW0016" {
		fields = append(fields, xmlField{"pwdType", "1"})
	}
	body := xmlObject(fields...)
	endpoint := f.ep.mailSMS + "?func=" + url.QueryEscape("/login/inlogin.action") + "&cguid=" + cguid()
	resp, err := f.postMail(withUserAgent(ctx, mailUserAgent), endpoint, mailXMLContentType, body)
	if err != nil {
		return "", fmt.Errorf("yun139: failed to verify 139 Mail SMS code: %w", err)
	}
	if resp.Code != "S_OK" {
		return "", fmt.Errorf("%w: code=%s summary=%s", errSMSCodeRejected, resp.Code, resp.Summary)
	}
	if resp.Var.LoginSuccessURL != "" {
		if successURL, parseErr := url.Parse(resp.Var.LoginSuccessURL); parseErr == nil {
			sid = successURL.Query().Get("sid")
		}
	}
	if sid == "" {
		// Some replies carry the session in a cookie instead
		sid = f.cookies.get("Os_SSo_Sid")
		if sid == "" {
			sid = f.cookies.get("sid")
		}
	}
	if sid == "" {
		return "", errors.New("yun139: 139 Mail accepted the SMS verification code but didn't return a session")
	}
	// The code can only be used once
	f.opt.SMSCode = ""
	f.m.Set(optSMSCode, "")
	return sid, nil
}

// passwordLogin logs into 139 Mail with the username and password and
// returns the session ID. The mail service may want the login to be
// confirmed with a code sent by SMS, see ErrSMSCodeRequired.
//
// Call with renewMu held
func (f *Fs) passwordLogin(ctx context.Context, password string) (sid string, err error) {
	requestID := cguid()
	form := url.Values{
		"UserName":             {f.opt.User},
		"passOld":              {""},
		"auto":                 {"on"},
		"Password":             {sha1Hex("fetion.com.cn:" + password)},
		"webIndexPagePwdLogin": {"1"},
		"pwdType":              {"1"},
		"clientId":             {mailClientID},
		"authType":             {"2"},
	}
	headers := map[string]string{
		"accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
		"accept-language":           "zh-CN,zh;q=0.9,zh-TW;q=0.8,en-US;q=0.7,en;q=0.6,en-GB;q=0.5",
		"cache-control":             "max-age=0",
		"dnt":                       "1",
		"origin":                    "https://mail.10086.cn",
		"priority":                  "u=0, i",
		"referer":                   "https://mail.10086.cn/default.html?&s=1&v=0&u=" + base64.StdEncoding.EncodeToString([]byte(f.opt.User)) + "&m=1&ec=S001&resource=indexLogin&clientid=" + mailClientID + "&auto=on&cguid=" + requestID + "&mtime=45",
		"sec-ch-ua":                 `"Microsoft Edge";v="141", "Not?A_Brand";v="8", "Chromium";v="141"`,
		"sec-ch-ua-mobile":          "?0",
		"sec-ch-ua-platform":        `"Windows"`,
		"sec-fetch-dest":            "document",
		"sec-fetch-mode":            "navigate",
		"sec-fetch-site":            "same-origin",
		"sec-fetch-user":            "?1",
		"upgrade-insecure-requests": "1",
		"Cookie":                    f.cookies.header(),
	}
	var resp *http.Response
	err = f.pacer.CallNoRetry(func() (bool, error) {
		opts := rest.Opts{
			Method:       "POST",
			RootURL:      f.ep.mailLogin,
			Body:         strings.NewReader(form.Encode()),
			ContentType:  "application/x-www-form-urlencoded",
			ExtraHeaders: headers,
			NoRedirect:   true, // the reply is a redirect carrying the session
			IgnoreStatus: true,
		}
		var callErr error
		resp, callErr = f.loginSrv.Call(withUserAgent(ctx, browserUserAgent), &opts)
		return f.shouldRetry(ctx, resp, callErr)
	})
	if resp != nil {
		f.cookies.merge(resp)
	}
	// The cookies are the device context of the next attempt, whether
	// or not this one succeeded
	f.saveCookies()
	if err != nil {
		return "", fmt.Errorf("yun139: 139 Mail login request failed: %w", err)
	}
	status := resp.StatusCode
	location := resp.Header.Get("Location")
	raw, readErr := rest.ReadBody(resp)
	fs.Debugf(f, "139 Mail login answered with status %d: %s", status, snippet(raw))
	if readErr != nil {
		return "", fmt.Errorf("yun139: failed to read 139 Mail login reply: %w", readErr)
	}
	if status != http.StatusFound && status != http.StatusMovedPermanently &&
		status != http.StatusSeeOther && status != http.StatusTemporaryRedirect {
		return "", fmt.Errorf("yun139: 139 Mail didn't accept the login (HTTP %d): check the user and pass, or log in at https://mail.10086.cn in a browser first", status)
	}
	if location == "" {
		return "", errors.New("yun139: 139 Mail didn't return a session: check the user and pass, or log in at https://mail.10086.cn in a browser first")
	}
	redirectURL, err := url.Parse(location)
	if err != nil {
		return "", fmt.Errorf("yun139: 139 Mail returned a malformed redirect %q: %w", location, err)
	}
	query := redirectURL.Query()
	riskCode := query.Get("ec")
	if riskCode != "" {
		// The session isn't worth anything until the code has been
		// verified: it must not be used to log in with the saved
		// cookies next time
		f.cookies.remove("Os_SSo_Sid")
		f.saveCookies()
		scene, ok := smsSceneForRisk(riskCode)
		if !ok {
			return "", fmt.Errorf("yun139: 139 Mail refused the login (risk control code %s): log in at https://mail.10086.cn in a browser first, or supply an authorization", riskCode)
		}
		code := strings.TrimSpace(f.opt.SMSCode)
		if code == "" {
			if err := f.sendSMSCode(ctx, scene); err != nil {
				return "", err
			}
			return "", fmt.Errorf("%w: 139 Mail sent a code to %s because it doesn't trust this device (risk control code %s). Rerun with --yun139-sms-code CODE, or run \"rclone config reconnect\" and supply the code there", ErrSMSCodeRequired, maskPhone(f.opt.User), riskCode)
		}
		return f.verifySMSCode(ctx, riskCode, code)
	}
	sid = query.Get("sid")
	if sid == "" {
		// Some logins carry the session in a cookie instead
		sid = f.cookies.get("Os_SSo_Sid")
		if sid == "" {
			sid = f.cookies.get("sid")
		}
	}
	if sid == "" {
		return "", errors.New("yun139: 139 Mail didn't return a session: check the user and pass, or log in at https://mail.10086.cn in a browser first")
	}
	return sid, nil
}

// getArtifact exchanges a 139 Mail session for the artifact the
// third party login needs
func (f *Fs) getArtifact(ctx context.Context, sid, rmkey string) (artifact string, err error) {
	query := url.Values{
		"func":  {"umc:getArtifact"},
		"sid":   {sid},
		"cguid": {cguid()},
	}
	headers := map[string]string{
		"Cookie": "RMKEY=" + rmkey,
	}
	var resp mailResponse
	err = f.pacer.Call(func() (bool, error) {
		opts := rest.Opts{
			Method:       "POST",
			RootURL:      f.ep.mailArtifact,
			Parameters:   query,
			ContentType:  "text/xml; charset=utf-8",
			ExtraHeaders: headers,
		}
		httpResp, callErr := f.loginSrv.Call(withUserAgent(ctx, mailUserAgent), &opts)
		if callErr != nil {
			return f.shouldRetry(ctx, httpResp, callErr)
		}
		raw, readErr := rest.ReadBody(httpResp)
		if readErr != nil {
			return false, fmt.Errorf("yun139: 139 Mail sent a malformed artifact reply: %w", readErr)
		}
		resp = parseMailResponse(raw)
		return false, nil
	})
	if err != nil {
		return "", fmt.Errorf("yun139: failed to exchange the 139 Mail session: %w", err)
	}
	artifact = resp.Var.Artifact
	if artifact == "" {
		return "", fmt.Errorf("yun139: 139 Mail didn't return an artifact: code=%s summary=%s", resp.Code, resp.Summary)
	}
	return artifact, nil
}

// marshalJSON marshals v as compact JSON with sorted keys, as the
// official client does before it encrypts a request. Unlike
// json.Marshal it leaves <, > and & alone.
func marshalJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

// pkcs7Pad pads data to a multiple of blockSize the way PKCS#7 says
func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padded := make([]byte, len(data)+padding)
	copy(padded, data)
	for i := len(data); i < len(padded); i++ {
		padded[i] = byte(padding)
	}
	return padded
}

// pkcs7Unpad removes a PKCS#7 padding
func pkcs7Unpad(data []byte, blockSize int) ([]byte, error) {
	length := len(data)
	if length == 0 || length%blockSize != 0 {
		return nil, errors.New("yun139: padded data has the wrong length")
	}
	padding := int(data[length-1])
	if padding == 0 || padding > blockSize || padding > length {
		return nil, errors.New("yun139: padded data has an invalid padding")
	}
	for _, b := range data[length-padding:] {
		if int(b) != padding {
			return nil, errors.New("yun139: padded data has an invalid padding")
		}
	}
	return data[:length-padding], nil
}

// encryptAES encrypts plaintext with AES-CBC and a random IV and
// returns base64(IV + ciphertext)
func encryptAES(plaintext, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("yun139: failed to make AES cipher: %w", err)
	}
	iv := make([]byte, block.BlockSize())
	if _, err := cryptorand.Read(iv); err != nil {
		return "", fmt.Errorf("yun139: failed to make IV: %w", err)
	}
	padded := pkcs7Pad(plaintext, block.BlockSize())
	out := make([]byte, len(iv)+len(padded))
	copy(out, iv)
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(out[len(iv):], padded)
	return base64.StdEncoding.EncodeToString(out), nil
}

// decryptAES undoes encryptAES
func decryptAES(encoded string, key []byte) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to decode reply: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to make AES cipher: %w", err)
	}
	blockSize := block.BlockSize()
	if len(raw) < 2*blockSize || len(raw)%blockSize != 0 {
		return nil, errors.New("yun139: encrypted reply has the wrong length")
	}
	iv, ciphertext := raw[:blockSize], raw[blockSize:]
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	return pkcs7Unpad(plaintext, blockSize)
}

// decryptECB decrypts ciphertext with AES in ECB mode
func decryptECB(ciphertext, key []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to make AES cipher: %w", err)
	}
	blockSize := block.BlockSize()
	if len(ciphertext) == 0 || len(ciphertext)%blockSize != 0 {
		return nil, errors.New("yun139: encrypted payload has the wrong length")
	}
	plaintext := make([]byte, len(ciphertext))
	for start, end := 0, blockSize; start < len(ciphertext); start, end = start+blockSize, end+blockSize {
		block.Decrypt(plaintext[start:end], ciphertext[start:end])
	}
	return pkcs7Unpad(plaintext, blockSize)
}

// describeReply returns the string fields of a JSON object for an
// error message, hiding the ones which carry credentials
func describeReply(raw []byte) string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return snippet(raw)
	}
	keys := make([]string, 0, len(obj))
	for key := range obj {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var parts []string
	for _, key := range keys {
		switch strings.ToLower(key) {
		case "authtoken", "token", "accesstoken", "refreshtoken":
			continue
		}
		var value string
		if json.Unmarshal(obj[key], &value) == nil && value != "" {
			parts = append(parts, key+"="+strconv.Quote(value))
		}
	}
	if len(parts) == 0 {
		return snippet(raw)
	}
	return strings.Join(parts, " ")
}

// thirdPartyLogin is the last step of the login: it turns the 139
// Mail artifact into the authorization the cloud API needs. The
// request and the reply are encrypted.
func (f *Fs) thirdPartyLogin(ctx context.Context, artifact string) (authorization, string, error) {
	var auth authorization
	body, err := marshalJSON(map[string]any{
		"clientkey_decrypt": "l3TryM&Q+X7@dzwk)qP",
		"clienttype":        "886",
		"cpid":              "507",
		"dycpwd":            artifact,
		"extInfo":           map[string]any{"ifOpenAccount": "0"},
		"loginMode":         "0",
		"msisdn":            f.opt.User,
		"pintype":           "13",
		"secinfo":           strings.ToUpper(sha1Hex("fetion.com.cn:" + artifact)),
		"version":           "20250901",
	})
	if err != nil {
		return auth, "", fmt.Errorf("yun139: failed to marshal login request: %w", err)
	}
	encrypted, err := encryptAES(body, loginKey1)
	if err != nil {
		return auth, "", err
	}
	headers := map[string]string{
		"hcy-cool-flag":       "1",
		"x-huawei-channelSrc": "10246600",
		"x-sdk-channelSrc":    "",
		"x-MM-Source":         "0",
		"x-UserAgent":         "android|23116PN5BC|android15|1.2.6|||1440x3200|10246600",
		"x-DeviceInfo":        "4|127.0.0.1|5|1.2.6|Xiaomi|23116PN5BC||02-00-00-00-00-00|android 15|1440x3200|android|||",
	}
	var raw []byte
	err = f.pacer.Call(func() (bool, error) {
		opts := rest.Opts{
			Method:       "POST",
			RootURL:      f.ep.userAPI + "/thirdlogin",
			Body:         strings.NewReader(encrypted),
			ContentType:  "text/plain;charset=UTF-8",
			ExtraHeaders: headers,
			IgnoreStatus: true, // the error replies are encrypted too
		}
		httpResp, callErr := f.loginSrv.Call(withUserAgent(ctx, userAPIUserAgent), &opts)
		if callErr != nil {
			return f.shouldRetry(ctx, httpResp, callErr)
		}
		raw, callErr = rest.ReadBody(httpResp)
		if callErr != nil {
			return false, fmt.Errorf("yun139: failed to read login reply: %w", callErr)
		}
		if httpResp.StatusCode != http.StatusOK {
			apiErr := &apiError{Status: httpResp.StatusCode}
			if retry, _ := f.shouldRetry(ctx, httpResp, apiErr); retry {
				return true, apiErr
			}
			// A final failure: the reason is in the encrypted body
			if plain, decryptErr := decryptLayer(raw, loginKey1); decryptErr == nil {
				return false, fmt.Errorf("yun139: login failed (HTTP %d): %s", httpResp.StatusCode, describeReply(plain))
			}
			return false, fmt.Errorf("yun139: login failed (HTTP %d)", httpResp.StatusCode)
		}
		return false, nil
	})
	if err != nil {
		return auth, "", fmt.Errorf("yun139: login request failed: %w", err)
	}
	plain, err := decryptLayer(raw, loginKey1)
	if err != nil {
		return auth, "", err
	}
	var outer struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(plain, &outer); err != nil {
		return auth, "", fmt.Errorf("yun139: login sent an unexpected reply: %s", describeReply(plain))
	}
	if outer.Data == "" {
		return auth, "", fmt.Errorf("yun139: login failed: %s", describeReply(plain))
	}
	innerHex, err := hex.DecodeString(outer.Data)
	if err != nil {
		return auth, "", fmt.Errorf("yun139: login sent a malformed payload: %w", err)
	}
	inner, err := decryptECB(innerHex, loginKey2)
	if err != nil {
		return auth, "", err
	}
	var result api.LoginResult
	if err := json.Unmarshal(inner, &result); err != nil {
		return auth, "", fmt.Errorf("yun139: login sent an unexpected payload: %w", err)
	}
	if result.AuthToken == "" || result.Account == "" {
		return auth, "", fmt.Errorf("yun139: login failed: %s", describeReply(inner))
	}
	if result.UserDomainID == "" {
		fs.Debugf(f, "Login didn't return the user domain ID: rclone about won't work until user_domain_id is set")
	}
	return authorization{
		clientType: "pc",
		account:    result.Account,
		token:      result.AuthToken,
		expiry:     tokenExpiry(result.AuthToken),
	}, result.UserDomainID, nil
}

// decryptLayer decrypts the reply of an encrypted endpoint, which may
// also be plain JSON
func decryptLayer(raw []byte, key []byte) ([]byte, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return trimmed, nil
	}
	plain, err := decryptAES(string(trimmed), key)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to decrypt login reply: %w", err)
	}
	return plain, nil
}

// ------------------------------------------------------------
// HTTP clients

// apiUserAgent is the user agent of the requests to the cloud: the
// browser the client info headers say rclone is
const apiUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// isDefaultRcloneUserAgent returns true if ua is what rclone sends
// unless the user says otherwise: nothing at all in tests and library
// use, or "rclone/" with the version in the full binary
func isDefaultRcloneUserAgent(ua string) bool {
	return ua == "" || ua == "rclone/" || ua == "rclone/"+fs.Version
}

// apiUserAgentFor returns the user agent for requests to the cloud:
// apiUserAgent, unless --user-agent was given explicitly
func apiUserAgentFor(ctx context.Context) string {
	if ci := fs.GetConfig(ctx); ci != nil && !isDefaultRcloneUserAgent(ci.UserAgent) {
		return ci.UserAgent
	}
	return apiUserAgent
}

// newHTTPClients makes the clients for the API and for the login
// endpoints. Both share one connection pool and send the user agent
// chosen for the cloud, unless the request carries one of its own.
//
// The login endpoints check the user agents of the official clients,
// which are passed in the context of each request and applied by a
// filter because the transport overrides the User-Agent header.
func newHTTPClients(ctx context.Context) (srv, loginSrv *rest.Client) {
	client := fshttp.NewClient(ctx)
	if tr, ok := client.Transport.(*fshttp.Transport); ok {
		tr.SetRequestFilter(func(req *http.Request) {
			ua := apiUserAgentFor(req.Context())
			if login, ok := req.Context().Value(userAgentKey{}).(string); ok {
				// The login endpoints want the user agent of the
				// official client they are talked to as
				ua = login
			}
			req.Header.Set("User-Agent", ua)
		})
	}
	// Cookies are managed by the backend itself
	client.Jar = nil
	srv = rest.NewClient(client).SetErrorHandler(apiErrorHandler)
	loginSrv = rest.NewClient(client)
	return srv, loginSrv
}

// askSMSCode asks for the code 139 Mail has sent to confirm the login.
// errText, if set, is shown before the question.
func askSMSCode(errText string) (*fs.ConfigOut, error) {
	out, err := fs.ConfigInputOptional("sms", "config_sms_code", "SMS verification code\n\n139 Mail sent a code to the phone of the account to confirm\nthe login. Enter it here. Press Enter to have a new code sent.")
	out.Option.Sensitive = true
	out.Error = errText
	return out, err
}

// newClient makes the Fs of a remote, in NewFs, and the one the config
// wizard logs in with. It is a variable so that the tests can point
// both at a local service.
var newClient = newAuthClient

// Config logs the user in and checks the credentials while the remote
// is being configured.
//
// It is a state machine: "authorize" logs in, and asks for the SMS
// code 139 Mail may want ("sms" passes the answer back).
func Config(ctx context.Context, name string, m configmap.Mapper, configIn fs.ConfigIn) (*fs.ConfigOut, error) {
	// Parse config into Options struct
	opt := new(Options)
	err := configstruct.Set(m, opt)
	if err != nil {
		return nil, fmt.Errorf("couldn't parse config into struct: %w", err)
	}

	switch configIn.State {
	case "":
		if opt.Authorization == "" && (opt.User == "" || opt.Pass == "") {
			return nil, errors.New("yun139 needs either an authorization or a user and pass")
		}
		return fs.ConfigGoto("authorize")

	case "authorize":
		// The SMS code the user was asked for arrives in the result
		if code := strings.TrimSpace(configIn.Result); code != "" {
			opt.SMSCode = code
		}
		saved := opt.Authorization
		f, err := newClient(ctx, name, "", m, opt)
		if err != nil {
			return nil, err
		}
		if opt.Authorization != saved {
			// The token was pasted with a "Basic " prefix or in another
			// flavour of base64: keep the form rclone sends it in
			m.Set(optAuthorization, opt.Authorization)
		}
		err = f.ensureAuthorization(ctx, false, 0)
		switch {
		case errors.Is(err, ErrSMSCodeRequired):
			return askSMSCode("")
		case errors.Is(err, errSMSCodeRejected):
			return askSMSCode(err.Error())
		case err != nil:
			return nil, err
		}
		// Find the cloud host, which also proves the credentials work
		if err := f.queryRoutePolicy(ctx); err != nil {
			return nil, err
		}
		return nil, nil

	case "sms":
		// An empty answer has a new code sent
		return fs.ConfigResult("authorize", strings.TrimSpace(configIn.Result))
	}
	return nil, fmt.Errorf("unknown state %q", configIn.State)
}

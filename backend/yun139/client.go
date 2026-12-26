package yun139

import (
	"bytes"
	"context"
	"crypto/md5"
	cryptorand "crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/lib/pacer"
	"github.com/rclone/rclone/lib/rest"
)

// jsonContentType is sent with the JSON request bodies
const jsonContentType = "application/json; charset=utf-8"

// chinaLocal is the time zone the service lives in. The signature
// timestamps are taken from it so that they are always close to the
// server's clock wherever rclone runs.
var chinaLocal = time.FixedZone("CST", 8*60*60)

// signTimestampLayout is the format of the timestamp in the signature header
const signTimestampLayout = "2006-01-02 15:04:05"

// encodeURIComponent percent encodes s like the JavaScript function of
// the same name: A-Z a-z 0-9 - _ . ! ~ * ' ( ) are left alone and
// every other byte of the UTF-8 representation is turned into %XX.
func encodeURIComponent(s string) string {
	var out strings.Builder
	out.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9',
			c == '-', c == '_', c == '.', c == '!', c == '~', c == '*',
			c == '\'', c == '(', c == ')':
			out.WriteByte(c)
		default:
			out.WriteByte('%')
			const hexDigits = "0123456789ABCDEF"
			out.WriteByte(hexDigits[c>>4])
			out.WriteByte(hexDigits[c&0x0F])
		}
	}
	return out.String()
}

// md5Hex returns the lower case hex MD5 digest of s
func md5Hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// calSign signs a request body the way the web client does. It isn't a
// keyed signature: the server can recompute it from the body and the
// timestamp and nonce it is sent with.
func calSign(body, ts, randStr string) string {
	encoded := encodeURIComponent(body)
	// The encoded body is pure ASCII so splitting it into bytes gives
	// the same characters as the JavaScript client sorts
	chars := strings.Split(encoded, "")
	sort.Strings(chars)
	sorted := base64.StdEncoding.EncodeToString([]byte(strings.Join(chars, "")))
	sum := md5Hex(sorted) + md5Hex(ts+":"+randStr)
	return strings.ToUpper(md5Hex(sum))
}

// randomString returns n random alphanumeric characters
func randomString(n int) (string, error) {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	salt := make([]byte, n)
	if _, err := cryptorand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to read random data: %w", err)
	}
	out := make([]byte, n)
	for i := range salt {
		// The small modulo bias is irrelevant for a nonce
		out[i] = letters[int(salt[i])%len(letters)]
	}
	return string(out), nil
}

// signHeader returns the value of the signature header for body
func signHeader(body []byte) (string, error) {
	ts := time.Now().In(chinaLocal).Format(signTimestampLayout)
	randStr, err := randomString(16)
	if err != nil {
		return "", err
	}
	return ts + "," + randStr + "," + calSign(string(body), ts, randStr), nil
}

// uploadConcurrency returns how many parts are uploaded at the same time
func (f *Fs) uploadConcurrency() int {
	return max(f.opt.UploadConcurrency, 1)
}

// clientInfo returns the X-Yun-Client-Info header for the configured client type
func (f *Fs) clientInfo() string {
	clientType := "9" // web client
	if f.opt.ClientType == clientTypePC {
		clientType = "13" // pc client
	}
	return "||" + clientType + "|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||dW5kZWZpbmVk||"
}

// cloudHeaders returns the headers of a personal cloud request. The
// signature covers body, so it has to be computed for the exact bytes
// which are sent.
func (f *Fs) cloudHeaders(body []byte, auth string) (map[string]string, error) {
	sign, err := signHeader(body)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"Accept":               "application/json, text/plain, */*",
		"Authorization":        "Basic " + auth,
		"Caller":               "web",
		"Cms-Device":           "default",
		"Mcloud-Channel":       "1000101",
		"Mcloud-Client":        "10701",
		"Mcloud-Route":         "001",
		"Mcloud-Sign":          sign,
		"Mcloud-Version":       "7.14.0",
		"x-DeviceInfo":         "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||",
		"x-huawei-channelSrc":  "10000034",
		"x-inner-ntwk":         "2",
		"x-m4c-caller":         "PC",
		"x-m4c-src":            "10002",
		"x-SvcType":            "1",
		"X-Yun-Api-Version":    "v1",
		"X-Yun-App-Channel":    "10000034",
		"X-Yun-Channel-Source": "10000034",
		"X-Yun-Client-Info":    f.clientInfo(),
		"X-Yun-Module-Type":    "100",
		"X-Yun-Svc-Type":       "1",
	}, nil
}

// userHeaders returns the headers of a request to the user service,
// which uses an older set of headers than the personal cloud.
func (f *Fs) userHeaders(body []byte, auth string) (map[string]string, error) {
	sign, err := signHeader(body)
	if err != nil {
		return nil, err
	}
	return map[string]string{
		"Accept":                 "application/json, text/plain, */*",
		"CMS-DEVICE":             "default",
		"Authorization":          "Basic " + auth,
		"mcloud-channel":         "1000101",
		"mcloud-client":          "10701",
		"mcloud-sign":            sign,
		"mcloud-version":         "7.14.0",
		"Origin":                 "https://yun.139.com",
		"Referer":                "https://yun.139.com/w/",
		"x-DeviceInfo":           "||9|7.14.0|chrome|120.0.0.0|||windows 10||zh-CN|||",
		"x-huawei-channelSrc":    "10000034",
		"x-inner-ntwk":           "2",
		"x-m4c-caller":           "PC",
		"x-m4c-src":              "10002",
		"x-SvcType":              "1",
		"Inner-Hcy-Router-Https": "1",
	}, nil
}

// apiError is a request the API didn't accept
type apiError struct {
	Status  int    // HTTP status code
	Code    string // code from the response if there was one
	Message string // message from the response if there was one
	Body    string // the raw body if it wasn't a Yun139 response
}

// Error returns a description of the error
func (e *apiError) Error() string {
	var out strings.Builder
	fmt.Fprintf(&out, "yun139: request failed (HTTP %d)", e.Status)
	if e.Code != "" {
		fmt.Fprintf(&out, ", code %q", e.Code)
	}
	if e.Message != "" {
		fmt.Fprintf(&out, ": %s", e.Message)
	} else if e.Body != "" {
		fmt.Fprintf(&out, ": %s", e.Body)
	}
	return out.String()
}

// apiErrorHandler decodes the body of a response with an error status
// into an apiError, closing the body.
func apiErrorHandler(resp *http.Response) error {
	body, err := rest.ReadBody(resp)
	if err != nil {
		return fmt.Errorf("yun139: error reading error out of body (HTTP %d): %w", resp.StatusCode, err)
	}
	out := &apiError{Status: resp.StatusCode}
	var env api.Response
	if json.Unmarshal(body, &env) == nil && (env.Code != "" || env.Message != "") {
		out.Code = env.Code
		out.Message = env.Message
		return out
	}
	out.Body = strings.TrimSpace(string(body))
	if len(out.Body) > 512 {
		out.Body = out.Body[:512] + "..."
	}
	return out
}

// authFailureMarkers are fragments of the code or message of a
// response which mean the authorization wasn't accepted. The service
// doesn't document its error codes so this is deliberately broad: a
// false match only costs one extra token renewal.
var authFailureMarkers = []string{
	"token", "unauthor", "not login", "login", "auth",
	"登录", "鉴权", "令牌", "认证", "授权",
}

// looksLikeAuthFailure returns true if the code or message of a
// response suggests the authorization was rejected.
func looksLikeAuthFailure(code, message string) bool {
	text := strings.ToLower(code + " " + message)
	for _, marker := range authFailureMarkers {
		if strings.Contains(text, marker) {
			return true
		}
	}
	return false
}

// isAuthFailure returns true if err means the authorization wasn't accepted
func isAuthFailure(err error) bool {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusUnauthorized {
			return true
		}
		return looksLikeAuthFailure(apiErr.Code, apiErr.Message)
	}
	return false
}

// callJSON posts in to url and decodes the reply into out, which must
// be a pointer to a struct embedding api.Response (or nil).
//
// If the service rejects the authorization it is renewed once and the
// request is repeated. When the renewal fails the request is repeated
// all the same, in case the rejection was a one off, and the error
// says why the authorization couldn't be renewed.
func (f *Fs) callJSON(ctx context.Context, url string, userAPI bool, in, out any) (err error) {
	headers := f.cloudHeaders
	if userAPI {
		headers = f.userHeaders
	}
	if out == nil {
		out = new(api.Response)
	}
	var renewErr error // why the authorization couldn't be renewed
	for attempt := 0; ; attempt++ {
		generation := f.tokenGeneration()
		err = f.postJSON(ctx, url, headers, in, out)
		if !isAuthFailure(err) {
			return err
		}
		if attempt > 0 {
			if renewErr != nil {
				return fmt.Errorf("%w (and renewing the authorization failed: %w)", err, renewErr)
			}
			return err
		}
		fs.Debugf(f, "Authorization rejected: %v", err)
		if renewErr = f.ensureAuthorization(ctx, true, generation); renewErr != nil {
			fs.Errorf(f, "Couldn't renew the authorization: %v", renewErr)
		}
	}
}

// postJSON does one signed JSON request and decodes the reply
func (f *Fs) postJSON(ctx context.Context, url string, headers func([]byte, string) (map[string]string, error), in, out any) (err error) {
	var body []byte
	if in != nil {
		body, err = json.Marshal(in)
		if err != nil {
			return fmt.Errorf("yun139: failed to marshal request body: %w", err)
		}
	}
	bodyLen := int64(len(body))
	var resp *http.Response
	err = f.pacer.Call(func() (bool, error) {
		auth, _ := f.token()
		extraHeaders, err := headers(body, auth)
		if err != nil {
			return false, err
		}
		opts := rest.Opts{
			Method:        "POST",
			RootURL:       url,
			Body:          bytes.NewReader(body),
			ContentLength: &bodyLen,
			ContentType:   jsonContentType,
			ExtraHeaders:  extraHeaders,
		}
		resp, err = f.srv.Call(ctx, &opts)
		return f.shouldRetry(ctx, resp, err)
	})
	if err != nil {
		return err
	}
	responder, ok := out.(api.Responder)
	if !ok {
		return fmt.Errorf("yun139: internal error: response type %T doesn't embed api.Response", out)
	}
	err = rest.DecodeJSON(resp, out)
	if err != nil {
		return fmt.Errorf("yun139: failed to decode response: %w", err)
	}
	env := responder.Result()
	if !env.Success {
		return &apiError{Status: resp.StatusCode, Code: env.Code, Message: env.Message}
	}
	return nil
}

// retryErrorCodes is a slice of error codes that we will retry
var retryErrorCodes = []int{
	429, // Too Many Requests
	500, // Internal Server Error
	502, // Bad Gateway
	503, // Service Unavailable
	504, // Gateway Timeout
	509, // Bandwidth Limit Exceeded
}

// shouldRetry returns a boolean as to whether this err deserves to be
// retried
func (f *Fs) shouldRetry(ctx context.Context, resp *http.Response, err error) (bool, error) {
	if fserrors.ContextError(ctx, &err) {
		return false, err
	}
	if resp != nil && resp.StatusCode == http.StatusTooManyRequests {
		if retryAfter, ok := retryAfter(resp.Header.Get("Retry-After")); ok {
			return true, pacer.RetryAfterError(err, retryAfter)
		}
	}
	// An expired authorization is renewed by the caller, not here
	if isAuthFailure(err) {
		return false, err
	}
	return fserrors.ShouldRetry(err) || fserrors.ShouldRetryHTTP(resp, retryErrorCodes), err
}

// retryAfter parses the Retry-After header of a response, which holds
// either a number of seconds or the time the request may be repeated.
func retryAfter(header string) (d time.Duration, ok bool) {
	header = strings.TrimSpace(header)
	if header == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(header, 10, 64); err == nil {
		if secs < 0 {
			secs = 0
		}
		return time.Duration(secs) * time.Second, true
	}
	if at, err := http.ParseTime(header); err == nil {
		return max(time.Until(at), 0), true
	}
	return 0, false
}

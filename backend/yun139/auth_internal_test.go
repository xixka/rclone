package yun139

import (
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/config/configmap"
	"github.com/rclone/rclone/fs/config/obscure"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The tests below follow the login: the password login of 139 Mail, the
// SMS verification it may ask for, the cookies of a previous login, the
// encrypted third party login, the token refresh, and what rclone does
// when the API rejects an authorization. The crypto helpers are
// checked on their own first.

// TestLoginCrypto checks the helpers of the login protocol
func TestLoginCrypto(t *testing.T) {
	// The digest of "fetion.com.cn:" and the password is what 139 Mail
	// wants as the password. The vectors were worked out elsewhere.
	assert.Equal(t, "8568d1f4e7020c2f707d35d9b231411ed0f8e8a2", sha1Hex("fetion.com.cn:"+testPass))
	assert.Equal(t, "591f3aa55fdaff6399caf95d6ec48ab9e2fc6d43", sha1Hex("移动"))

	// The XML the mail endpoints take is a list of named strings
	doc := xmlObject(xmlField{"a", `1<2&"'"`}, xmlField{"b", ""}, xmlField{"c", "移动"})
	var parsed fakeMailObject
	require.NoError(t, xml.Unmarshal([]byte(doc), &parsed))
	assert.Equal(t, map[string]string{"a": `1<2&"'"`, "b": "", "c": "移动"}, parsed.fields())
	assert.Equal(t, `<object><string name="a">1&lt;2&amp;&#34;&#39;</string></object>`,
		xmlObject(xmlField{"a", `1<2&"'`}))
	assert.Equal(t, mailXMLContentType, "application/xml; charset=utf-8")

	// The third party login is sent as JSON with its keys sorted and
	// its characters left as they are
	raw, err := marshalJSON(map[string]string{"z": "last", "a": "<&>", "m": "1"})
	require.NoError(t, err)
	assert.Equal(t, `{"a":"<&>","m":"1","z":"last"}`, string(raw))

	// 139 Mail doesn't always answer with strict JSON
	assert.Equal(t, mailResponse{Code: "S_OK", Summary: "fine"}, parseMailResponse([]byte(`{"code":"S_OK","summary":"fine"}`)))
	assert.Equal(t, mailResponse{
		Code: "S_OK", Summary: "ok",
		Var: struct {
			LoginSuccessURL string `json:"loginSuccessUrl"`
			Artifact        string `json:"artifact"`
		}{LoginSuccessURL: "https://mail.10086.cn/appmail?sid=SID-9", Artifact: "A-1"},
	}, parseMailResponse([]byte(`{code: 'S_OK', summary: "ok", var: {artifact: 'A-1', loginSuccessUrl: "https://mail.10086.cn/appmail?sid=SID-9"}}`)))
	assert.Equal(t, mailResponse{}, parseMailResponse([]byte(`<html>down</html>`)))

	// PKCS#7 padding
	assert.Equal(t, append([]byte("YELLOW SUBMARINE"), bytes16(16)...), pkcs7Pad([]byte("YELLOW SUBMARINE"), 16))
	assert.Equal(t, bytes16(8), pkcs7Pad(nil, 8))
	assert.Equal(t, append([]byte("a"), bytes16(7)...), pkcs7Pad([]byte("a"), 8))
	unpadded, err := pkcs7Unpad(pkcs7Pad([]byte("移动 and more"), 16), 16)
	require.NoError(t, err)
	assert.Equal(t, "移动 and more", string(unpadded))
	for _, bad := range [][]byte{nil, {1}, {1, 2, 3}, {5, 5, 5, 5, 9}} {
		_, err := pkcs7Unpad(bad, 4)
		assert.Error(t, err, "%v", bad)
	}

	// AES CBC with an IV in front of the ciphertext: a different one
	// every time, and a fixed key length
	plain := []byte(`{"dycpwd":"ARTIFACT-1","msisdn":"13800000000"}`)
	first, err := encryptAES(plain, loginKey1)
	require.NoError(t, err)
	second, err := encryptAES(plain, loginKey1)
	require.NoError(t, err)
	assert.NotEqual(t, first, second, "the IV should be random")
	raw, err = base64.StdEncoding.DecodeString(first)
	require.NoError(t, err)
	assert.Zero(t, len(raw)%16, "the IV and the ciphertext are in whole blocks")
	assert.Greater(t, len(raw), 16+len(plain), "IV, ciphertext and padding")
	for _, encoded := range []string{first, second} {
		got, err := decryptAES(encoded, loginKey1)
		require.NoError(t, err)
		assert.Equal(t, plain, got)
	}
	assert.Equal(t, len(loginKey1), 24, "AES-192")
	assert.Equal(t, len(loginKey2), 16, "AES-128")
	_, err = decryptAES(base64.StdEncoding.EncodeToString(make([]byte, 16)), loginKey1)
	assert.Error(t, err, "an IV without any ciphertext")
	_, err = decryptAES("not base64", loginKey1)
	assert.Error(t, err)
	_, err = decryptECB(nil, loginKey2)
	assert.Error(t, err)
	_, err = decryptECB(make([]byte, 15), loginKey2)
	assert.Error(t, err)

	// The account is encrypted with the public key of 139 Mail with a
	// padding which is random
	name, err := encryptMailLoginName(testAccount)
	require.NoError(t, err)
	encoded, err := base64.StdEncoding.DecodeString(name)
	require.NoError(t, err)
	assert.Len(t, encoded, 256, "a 2048 bit key")
	assert.NotContains(t, name, testAccount)

	// Replies are described without their credentials
	assert.Equal(t, `result="1" resultDesc="bad artifact"`, describeReply([]byte(`{"result":"1","authToken":"SECRET","resultDesc":"bad artifact","accessToken":"SECRET"}`)))
	assert.Equal(t, strings.Repeat("x", 200)+"...", snippet([]byte(strings.Repeat("x", 300))), "the start of a long reply")
	assert.Equal(t, "(empty)", snippet(nil))

	// Risk control codes
	for _, tc := range []struct {
		code  string
		scene int
		ok    bool
	}{
		{"S025", 1, true},
		{"S035", 1, true},
		{"PML401010062", 2, true},
		{"MW0016", 4, true},
		{"S001", 0, false},
		{"", 0, false},
	} {
		scene, ok := smsSceneForRisk(tc.code)
		assert.Equal(t, tc.scene, scene, "scene for %q", tc.code)
		assert.Equal(t, tc.ok, ok, "can be dealt with by SMS: %q", tc.code)
	}

	// Which failures mean the authorization wasn't accepted
	assert.True(t, looksLikeAuthFailure("19001", "登录失效，请重新登录"))
	assert.True(t, looksLikeAuthFailure("", "Not AuthoriZed"))
	assert.True(t, looksLikeAuthFailure("token_invalid", ""))
	assert.False(t, looksLikeAuthFailure("list_failed", "listing is not possible now"))
	assert.False(t, looksLikeAuthFailure("", ""))

	assert.Equal(t, "138****0000", maskPhone(testAccount))
	assert.Equal(t, "12345", maskPhone("12345"))

	// Retry-After holds a number of seconds or a date
	d, ok := retryAfter(" 7 ")
	assert.True(t, ok)
	assert.Equal(t, 7*time.Second, d)
	d, ok = retryAfter(time.Now().Add(time.Hour).UTC().Format(http.TimeFormat))
	assert.True(t, ok)
	assert.Less(t, d, time.Hour)
	assert.Greater(t, d, 55*time.Minute)
	_, ok = retryAfter("soon")
	assert.False(t, ok)
	_, ok = retryAfter("")
	assert.False(t, ok)
}

// mGet returns the value of a key of a config, failing the test if it
// isn't set
func mGet(t *testing.T, m configmap.Simple, key string) string {
	value, ok := m.Get(key)
	require.True(t, ok, "%q should be set", key)
	return value
}

// bytes16 returns n bytes of the value n
func bytes16(n int) []byte {
	return bytesOf(byte(n), n)
}

// bytesOf returns n copies of b
func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// TestAuthorization checks how the credentials are parsed and written
func TestAuthorization(t *testing.T) {
	expiry := time.UnixMilli(1900000000000)
	a := authorization{clientType: "pc", account: testAccount, token: "part1|part2|part3|1900000000000", expiry: expiry}
	assert.Equal(t, expiry, tokenExpiry(a.token))
	parsed, err := parseAuthorization(a.encode())
	require.NoError(t, err)
	assert.Equal(t, a, parsed)

	// As pasted from the browser: with the prefix, or in another
	// flavour of base64
	token := "a|b|c|1900000000000"
	for _, pasted := range []string{
		"Basic " + basicCredentials("pc", testAccount, token),
		"\n" + basicCredentials("pc", testAccount, token) + " ",
		base64.RawURLEncoding.EncodeToString([]byte("pc:" + testAccount + ":" + token)),
		base64.URLEncoding.EncodeToString([]byte("pc:" + testAccount + ":" + token)),
		base64.RawStdEncoding.EncodeToString([]byte("pc:" + testAccount + ":" + token)),
	} {
		parsed, err := parseAuthorization(pasted)
		require.NoError(t, err, "%q", pasted)
		assert.Equal(t, authorization{clientType: "pc", account: testAccount, token: token, expiry: expiry}, parsed)
	}

	// A token which doesn't say when it runs out is taken as it is
	parsed, err = parseAuthorization(basicCredentials("pc", testAccount, "a|b|c"))
	require.NoError(t, err)
	assert.True(t, parsed.expiry.IsZero())
	assert.True(t, tokenExpiry("a|b|c|x|1900000000000").IsZero(), "only the fourth field counts")
	assert.True(t, tokenExpiry("a|b|c|x|soon").IsZero())

	for _, bad := range []string{"", "   ", "Basic ", "not base64!", "YQ==", basicCredentials("", testAccount, token), basicCredentials("pc", "", token), basicCredentials("pc", testAccount, "")} {
		_, err := parseAuthorization(bad)
		require.Error(t, err, "%q", bad)
		assert.True(t, errors.Is(err, errAuthorizationInvalid), "%q: %v", bad, err)
	}
}

// TestCookieJar checks the cookies of 139 Mail are kept and sent
func TestCookieJar(t *testing.T) {
	jar := parseCookieHeader("")
	assert.Empty(t, jar.cookies)
	jar = parseCookieHeader("Os_SSo_Sid=SID-1; RMKEY=rm-1; odd; =noname")
	assert.Equal(t, "Os_SSo_Sid=SID-1; RMKEY=rm-1; odd=", jar.header(), "cookies without a value are kept, ones without a name are not")
	assert.Equal(t, "rm-1", jar.get("RMKEY"))
	assert.Equal(t, "", jar.get("nope"))

	jar.set("RMKEY", "rm-2")
	jar.set("JSESSIONID", "session-1")
	assert.Equal(t, "Os_SSo_Sid=SID-1; RMKEY=rm-2; odd=; JSESSIONID=session-1", jar.header())

	// What a reply sets is merged in, and what it expires is dropped
	resp := &http.Response{Header: http.Header{}}
	resp.Header.Add("Set-Cookie", "RMKEY=rm-3; Path=/; HttpOnly")
	resp.Header.Add("Set-Cookie", "Os_SSo_Sid=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/")
	resp.Header.Add("Set-Cookie", "t=; Max-Age=0; Path=/")
	resp.Header.Add("Set-Cookie", "gone=soon; Max-Age=-1; Path=/")
	resp.Header.Add("Set-Cookie", "later=soon; Max-Age=600; Path=/")
	resp.Header.Add("Set-Cookie", "old=yesterday; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Path=/")
	jar.merge(resp)
	assert.Equal(t, "RMKEY=rm-3; odd=; JSESSIONID=session-1; later=soon", jar.header())

	jar.remove("odd")
	jar.remove("not there")
	assert.Equal(t, "RMKEY=rm-3; JSESSIONID=session-1; later=soon", jar.header())
}

// TestPasswordLogin follows a login with the user and pass: the
// password login of 139 Mail, the artifact, and the encrypted third
// party login which turns it into the authorization of the cloud
func TestPasswordLogin(t *testing.T) {
	s := newFakeService(t)
	f, m := s.newLoginFs(t)
	ctx := testContext(t)

	auth, userDomainID, err := f.login(ctx)
	require.NoError(t, err)

	// Step 1: the password login. The password goes as its digest.
	logins := s.callsTo("/Login/Login.ashx")
	require.Len(t, logins, 1)
	form, err := url.ParseQuery(string(logins[0].body))
	require.NoError(t, err)
	assert.Equal(t, "POST", logins[0].method)
	assert.Equal(t, "application/x-www-form-urlencoded", logins[0].header.Get("Content-Type"))
	assert.Equal(t, testAccount, form.Get("UserName"))
	assert.Equal(t, "8568d1f4e7020c2f707d35d9b231411ed0f8e8a2", form.Get("Password"), "sha1 of fetion.com.cn: and the password")
	assert.Equal(t, mailClientID, form.Get("clientId"))
	assert.Equal(t, browserUserAgent, logins[0].header.Get("User-Agent"))
	assert.Equal(t, "https://mail.10086.cn", logins[0].header.Get("Origin"))
	assert.Empty(t, logins[0].header.Get("Cookie"), "there are no saved cookies yet")
	assert.NotContains(t, string(logins[0].body), testPass)
	assert.NotContains(t, logins[0].header.Get("Referer"), testPass)

	// Step 2: the session is exchanged for an artifact
	artifacts := s.callsTo("/mail/setting/s")
	require.Len(t, artifacts, 1)
	assert.Equal(t, "POST", artifacts[0].method)
	assert.Equal(t, "umc:getArtifact", artifacts[0].query.Get("func"))
	assert.Equal(t, "SID-1", artifacts[0].query.Get("sid"))
	assert.Regexp(t, `^\d{13,}$`, artifacts[0].query.Get("cguid"))
	assert.Equal(t, "RMKEY=rm-1", artifacts[0].header.Get("Cookie"))
	assert.Equal(t, mailUserAgent, artifacts[0].header.Get("User-Agent"))

	// Step 3: the artifact is turned into the authorization the cloud
	// needs, in a request only the service can read
	logins3 := s.callsTo("/user/thirdlogin")
	require.Len(t, logins3, 1)
	assert.Equal(t, "POST", logins3[0].method)
	assert.Equal(t, "text/plain;charset=UTF-8", logins3[0].header.Get("Content-Type"))
	assert.Equal(t, userAPIUserAgent, logins3[0].header.Get("User-Agent"))
	assert.Equal(t, "1", logins3[0].header.Get("hcy-cool-flag"))
	assert.Equal(t, "10246600", logins3[0].header.Get("x-huawei-channelSrc"))
	assert.NotContains(t, string(logins3[0].body), "ARTIFACT-1")
	fields, plain := fakeDecryptLogin(t, string(logins3[0].body), loginKey1)
	assert.Equal(t, map[string]any{
		"clientkey_decrypt": "l3TryM&Q+X7@dzwk)qP",
		"clienttype":        "886",
		"cpid":              "507",
		"dycpwd":            "ARTIFACT-1",
		"extInfo":           map[string]any{"ifOpenAccount": "0"},
		"loginMode":         "0",
		"msisdn":            testAccount,
		"pintype":           "13",
		"secinfo":           "F45E141A56C083EF9B122C6F0B2D22E01DE5925B",
		"version":           "20250901",
	}, fields)
	// The keys are in order, as the client the keys belong to sends them
	at := -1
	for _, key := range []string{"clientkey_decrypt", "clienttype", "cpid", "dycpwd", "extInfo", "loginMode", "msisdn", "pintype", "secinfo", "version"} {
		i := strings.Index(string(plain), `"`+key+`":`)
		require.Greater(t, i, at, "key %s should follow the previous one in %s", key, plain)
		at = i
	}

	// The result is what the cloud API wants
	assert.Equal(t, "pc", auth.clientType)
	assert.Equal(t, testAccount, auth.account)
	assert.True(t, strings.HasPrefix(auth.token, "t1|t2|t3|"), auth.token)
	assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), auth.expiry, time.Minute)
	assert.Equal(t, "udid-1", userDomainID)

	// The cookies of the session are kept for the next login
	assert.Equal(t, "SID-1", f.cookies.get("Os_SSo_Sid"))
	assert.Equal(t, "rm-1", f.cookies.get("RMKEY"))
	saved, ok := m.Get("mail_cookies")
	require.True(t, ok)
	assert.Equal(t, "RMKEY=rm-1; Os_SSo_Sid=SID-1; JSESSIONID=session-1", saved)

	// Nothing else is saved before the authorization is installed
	_, ok = m.Get("authorization")
	assert.False(t, ok)
	f.setAuthorization(auth, userDomainID)
	saved, ok = m.Get("authorization")
	require.True(t, ok)
	assert.Equal(t, basicCredentials("pc", testAccount, auth.token), saved)
	assert.Equal(t, "udid-1", mGet(t, m, "user_domain_id"))
	assert.Equal(t, 1, int(f.tokenGeneration()))

	// The new authorization is good for the API
	require.NoError(t, f.queryRoutePolicy(ctx))
	assert.Equal(t, s.srv.URL+"/cloud", f.ep.cloudAPI)
	route := s.callsTo("/user/route/qryRoutePolicy")
	require.Len(t, route, 1)
	assert.Equal(t, "Basic "+auth.encode(), route[0].header.Get("Authorization"))

	// A wrong password is reported as such, and leaves no cookies behind
	s2 := newFakeService(t)
	f2, m2 := s2.newLoginFs(t)
	f2.opt.Pass = obscure.MustObscure("not-the-password")
	_, _, err = f2.login(ctx)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "didn't accept the login (HTTP 403)")
	_, ok = m2.Get("mail_cookies")
	assert.False(t, ok)
	assert.Empty(t, s2.callsTo("/mail/setting/s"))
}

// TestSMSLogin follows a login which 139 Mail wants confirmed with a
// code sent by SMS
func TestSMSLogin(t *testing.T) {
	for _, tc := range []struct {
		risk    string
		scene   string
		pwdType string // sent for this risk control code
	}{
		{"S025", "1", ""},
		{"PML401010062", "2", ""},
		{"MW0016", "4", "1"},
	} {
		t.Run(tc.risk, func(t *testing.T) {
			s := newFakeService(t)
			s.riskCode = tc.risk
			f, m := s.newLoginFs(t)
			ctx := testContext(t)

			// The first attempt has the code sent and explains what to do
			err := f.ensureAuthorization(ctx, false, 0)
			require.ErrorIs(t, err, ErrSMSCodeRequired)
			assert.Contains(t, err.Error(), "138****0000", "the message should say where the code was sent, without the whole number")
			assert.NotContains(t, err.Error(), testAccount)
			assert.Contains(t, err.Error(), "sms-code")
			assert.Contains(t, err.Error(), tc.risk)
			sms := s.callsTo("/mail/s")
			require.Len(t, sms, 1)
			assert.Equal(t, "login:sendSmsCodeByScene", sms[0].query.Get("func"))
			var doc fakeMailObject
			require.NoError(t, xml.Unmarshal(sms[0].body, &doc))
			assert.Equal(t, tc.scene, doc.fields()["scene"])
			assert.Equal(t, mailClientID, doc.fields()["clientId"])
			assert.NotEmpty(t, doc.fields()["loginName"])
			assert.NotEqual(t, testAccount, doc.fields()["loginName"], "the account is encrypted")
			assert.Equal(t, mailXMLContentType, sms[0].header.Get("Content-Type"))
			assert.Equal(t, mailUserAgent, sms[0].header.Get("User-Agent"))
			_, ok := m.Get("authorization")
			assert.False(t, ok, "nothing is authorized yet")
			assert.Empty(t, s.callsTo("/user/thirdlogin"))

			// A wrong code is reported, and no new code is asked for
			s.smsCode = "135790"
			f.opt.SMSCode = "000000"
			err = f.ensureAuthorization(ctx, false, 0)
			require.ErrorIs(t, err, errSMSCodeRejected)
			assert.Contains(t, err.Error(), "S401")
			assert.Len(t, s.callsTo("/mail/s"), 2)
			assert.Equal(t, "000000", f.opt.SMSCode, "the code is kept to be corrected")

			// With the right code the login goes through, and the
			// code is forgotten
			f.opt.SMSCode = "135790"
			require.NoError(t, f.ensureAuthorization(ctx, false, 0))
			assert.Len(t, s.callsTo("/mail/s"), 3)
			var verify fakeMailObject
			require.NoError(t, xml.Unmarshal(s.callsTo("/mail/s")[2].body, &verify))
			assert.Equal(t, "/login/inlogin.action", s.callsTo("/mail/s")[2].query.Get("func"))
			fields := verify.fields()
			assert.Equal(t, sha1Hex("fetion.com.cn:135790"), fields["loginPassword"], "the code goes as a digest too")
			assert.Equal(t, mailClientID, fields["clientId"])
			assert.Equal(t, "2", fields["authType"])
			assert.Equal(t, tc.pwdType, fields["pwdType"])
			assert.Empty(t, f.opt.SMSCode)
			saved, _ := m.Get("sms_code")
			assert.Equal(t, "", saved)
			// The session of the verification, and its RMKEY cookie, are used
			artifacts := s.callsTo("/mail/setting/s")
			require.Len(t, artifacts, 1)
			// The session of the third password login (the first two
			// weren't verified), and the RMKEY cookie set with it
			assert.Equal(t, "SID-4", artifacts[0].query.Get("sid"))
			assert.Equal(t, "RMKEY=rm-4", artifacts[0].header.Get("Cookie"))
			require.Len(t, s.callsTo("/Login/Login.ashx"), 3, "the password is sent again with every attempt")
			require.NoError(t, f.queryRoutePolicy(ctx))
		})
	}
}

// TestSMSCodeUpFront checks a code given in the options is used without
// another one being asked for, and that a risk control code which
// can't be dealt with is said so
func TestSMSCodeUpFront(t *testing.T) {
	s := newFakeService(t)
	s.riskCode = "S025"
	s.smsCode = "246810"
	f, _ := s.newLoginFs(t)
	f.opt.SMSCode = "246810"
	require.NoError(t, f.ensureAuthorization(testContext(t), false, 0))
	calls := s.callsTo("/mail/s")
	require.Len(t, calls, 1, "no code is sent")
	assert.Equal(t, "/login/inlogin.action", calls[0].query.Get("func"))

	s2 := newFakeService(t)
	s2.riskCode = "X999"
	f2, _ := s2.newLoginFs(t)
	err := f2.ensureAuthorization(testContext(t), false, 0)
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrSMSCodeRequired))
	assert.Contains(t, err.Error(), "risk control code X999")
	assert.Empty(t, s2.callsTo("/mail/s"))
}

// TestCookieLogin checks the cookies of a previous login are used in
// place of the password, and the password is used when they have run out
func TestCookieLogin(t *testing.T) {
	s := newFakeService(t)
	f, m := s.newLoginFs(t)
	ctx := testContext(t)
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	require.Len(t, s.callsTo("/Login/Login.ashx"), 1)
	cookies, ok := m.Get("mail_cookies")
	require.True(t, ok)
	require.NotEmpty(t, cookies)

	// The next run of rclone starts with the saved cookies and no
	// token or password
	newOptions := func() *Options {
		return &Options{User: testAccount, MailCookies: cookies, ClientType: clientTypeWeb, UploadConcurrency: 1, RapidUpload: true, Enc: defaultEncoding}
	}
	config := func() configmap.Simple {
		return configmapSimple(map[string]string{"type": "yun139", "user": testAccount, "mail_cookies": cookies})
	}
	m2 := config()
	f2, err := newAuthClient(ctx, "TestYun139", "", m2, newOptions())
	require.NoError(t, err)
	s.pointAt(f2)

	// The cookies log in without the password, as there is no token
	require.NoError(t, f2.ensureAuthorization(ctx, false, 0))
	assert.Len(t, s.callsTo("/Login/Login.ashx"), 1, "no password login")
	artifacts := s.callsTo("/mail/setting/s")
	require.Len(t, artifacts, 2)
	assert.Equal(t, "SID-1", artifacts[1].query.Get("sid"))
	assert.Equal(t, "RMKEY=rm-1", artifacts[1].header.Get("Cookie"))
	require.NoError(t, f2.queryRoutePolicy(ctx))

	// When that token is refused, the cookies are used again
	s.forgetTokens()
	require.NoError(t, f2.ensureAuthorization(ctx, true, f2.tokenGeneration()))
	assert.Len(t, s.callsTo("/Login/Login.ashx"), 1, "still no password login")
	artifacts = s.callsTo("/mail/setting/s")
	require.Len(t, artifacts, 3)
	assert.Equal(t, "SID-1", artifacts[2].query.Get("sid"))
	require.NoError(t, f2.queryRoutePolicy(ctx))

	// When the cookies have run out too, there is nothing to log in
	// with, and the error says so
	s.forgetTokens()
	s.refuseSID = "SID-1"
	err = f2.ensureAuthorization(ctx, true, f2.tokenGeneration())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no user and pass to log in with")
	assert.Contains(t, err.Error(), "login with the saved cookies failed")
	assert.Contains(t, err.Error(), "the session has run out")
	assert.Len(t, s.callsTo("/Login/Login.ashx"), 1)
	assert.Len(t, s.callsTo("/mail/setting/s"), 4)

	// With a password, the cookies are tried first and then it is used
	m3 := config()
	opt := newOptions()
	opt.Pass = obscure.MustObscure(testPass)
	f3, err := newAuthClient(ctx, "TestYun139", "", m3, opt)
	require.NoError(t, err)
	s.pointAt(f3)
	require.NoError(t, f3.ensureAuthorization(ctx, false, 0))
	assert.Len(t, s.callsTo("/Login/Login.ashx"), 2, "one password login")
	artifacts = s.callsTo("/mail/setting/s")
	require.Len(t, artifacts, 6)
	assert.Equal(t, "SID-1", artifacts[4].query.Get("sid"), "the saved cookies are tried first")
	assert.Equal(t, "SID-2", artifacts[5].query.Get("sid"))
	saved, ok := m3.Get("mail_cookies")
	require.True(t, ok)
	assert.Equal(t, "SID-2", parseCookieHeader(saved).get("Os_SSo_Sid"))
	assert.Equal(t, "rm-2", parseCookieHeader(saved).get("RMKEY"))
	_, ok = m3.Get("authorization")
	assert.True(t, ok)
}

// TestTokenRefresh checks the authorization is renewed before it runs
// out, without a login when the refresh endpoint plays along
func TestTokenRefresh(t *testing.T) {
	s := newFakeService(t)
	f, m := s.newFs(t, nil)
	ctx := testContext(t)
	refreshes := func() int { return len(s.callsTo("/tellin/authTokenRefresh.do")) }

	// A token which is valid for long isn't touched
	old := s.loginAs(f, testAccount, time.Now().Add(100*24*time.Hour))
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	assert.Equal(t, old, f.authorization)
	assert.Zero(t, refreshes())
	assert.Empty(t, s.callsTo("/Login/Login.ashx"))

	// One which runs out soon is refreshed, which needs neither the
	// password nor the cookies
	expiring := testAuthorization(testAccount, time.Now().Add(10*24*time.Hour))
	s.acceptToken(expiring.clientType, testAccount, expiring.token)
	f.setAuthorization(expiring, "")
	newToken := "n1|n2|n3|" + fmt.Sprint(time.Now().Add(30*24*time.Hour).UnixMilli())
	s.refreshToken = newToken
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	require.Equal(t, 1, refreshes())
	call := s.callsTo("/tellin/authTokenRefresh.do")[0]
	assert.Equal(t, "application/xml", call.header.Get("Content-Type"))
	assert.Empty(t, call.header.Get("Authorization"), "the token is in the XML document")
	assert.Empty(t, call.header.Get("Mcloud-Sign"))
	var req api.TokenRefreshRequest
	require.NoError(t, xml.Unmarshal(call.body, &req))
	assert.Equal(t, "root", req.XMLName.Local)
	assert.Equal(t, expiring.token, req.Token)
	assert.Equal(t, testAccount, req.Account)
	assert.Equal(t, "656", req.ClientType)
	assert.Equal(t, basicCredentials("pc", testAccount, newToken), f.authorization)
	assert.Empty(t, s.callsTo("/Login/Login.ashx"))
	saved, ok := m.Get("authorization")
	require.True(t, ok)
	assert.Equal(t, basicCredentials("pc", testAccount, newToken), saved, "the refreshed token is saved for the next run")
	assert.Equal(t, "udid-"+testAccount, f.domainID(), "the user domain is kept")

	// The refreshed token is good for the API, and isn't refreshed again
	require.NoError(t, f.queryRoutePolicy(ctx))
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	assert.Equal(t, 1, refreshes())

	// A token which doesn't say when it runs out is used until the
	// service refuses it
	undated := authorization{clientType: "pc", account: testAccount, token: "a|b|c"}
	s.acceptToken("pc", testAccount, "a|b|c")
	f.setAuthorization(undated, "")
	s.refreshToken = ""
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	assert.Equal(t, 1, refreshes())
	assert.Equal(t, undated.encode(), f.authorization)

	// When the refresh is refused and the token is still good for now,
	// it is kept: the service will say when it is no longer accepted
	s.acceptToken(expiring.clientType, testAccount, expiring.token)
	f.setAuthorization(expiring, "")
	require.NoError(t, f.ensureAuthorization(ctx, false, 0))
	assert.Equal(t, 2, refreshes())
	assert.Equal(t, expiring.encode(), f.authorization)

	// Once it has run out, there is no way around logging in again:
	// without a user and pass that is an error which says why
	expired := testAuthorization(testAccount, time.Now().Add(-time.Hour))
	s.acceptToken(expired.clientType, testAccount, expired.token)
	f.setAuthorization(expired, "")
	err := f.ensureAuthorization(ctx, false, 0)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token is bad", "the reason of the refresh endpoint")
	assert.Contains(t, err.Error(), "no user and pass to log in with")
	assert.Equal(t, 3, refreshes())

	// The same when the service refuses a token which looks good
	rejected := s.loginAs(f, testAccount, time.Now().Add(100*24*time.Hour))
	s.forgetTokens()
	err = f.ensureAuthorization(ctx, true, f.tokenGeneration())
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no user and pass to log in with")
	assert.Equal(t, rejected, f.authorization)
}

// TestAuthFailureRenewal checks what a request does when the API
// rejects its authorization
func TestAuthFailureRenewal(t *testing.T) {
	// list makes a request which is refused while the service doesn't
	// accept the current token
	list := func(ctx context.Context, f *Fs) error {
		_, err := f.listAll(ctx, rootID, func(*api.File) bool { return true })
		return err
	}
	fresh := func(t *testing.T) (*fakeService, *Fs, context.Context) {
		s := newFakeService(t)
		f, _ := s.newFs(t, nil)
		return s, f, testContext(t)
	}
	const workers = 8
	inParallel := func(ctx context.Context, f *Fs) []error {
		errs := make([]error, workers)
		var wg sync.WaitGroup
		for i := range errs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = list(ctx, f)
			}()
		}
		wg.Wait()
		return errs
	}

	t.Run("a one-off rejection is retried", func(t *testing.T) {
		s, f, ctx := fresh(t)
		s.authRejects = 1
		require.NoError(t, list(ctx, f))
		assert.Len(t, s.callsTo("/cloud/file/list"), 2)
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1, "the token is offered to the refresh endpoint")
	})

	t.Run("a refreshed token is used for the retry", func(t *testing.T) {
		s, f, ctx := fresh(t)
		old := s.loginAs(f, testAccount, time.Now().Add(100*24*time.Hour))
		newToken := "n1|n2|n3|" + fmt.Sprint(time.Now().Add(30*24*time.Hour).UnixMilli())
		s.refreshToken = newToken
		s.forgetTokens() // the old token is refused for good
		require.NoError(t, list(ctx, f))
		calls := s.callsTo("/cloud/file/list")
		require.Len(t, calls, 2)
		assert.Equal(t, "Basic "+old, calls[0].header.Get("Authorization"))
		assert.Equal(t, "Basic "+basicCredentials("pc", testAccount, newToken), calls[1].header.Get("Authorization"))
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1)
		assert.Empty(t, s.callsTo("/Login/Login.ashx"))
	})

	t.Run("the password is used when the token can't be refreshed", func(t *testing.T) {
		s := newFakeService(t)
		f, m := s.newLoginFs(t)
		ctx := testContext(t)
		old := s.loginAs(f, testAccount, time.Now().Add(100*24*time.Hour))
		s.forgetTokens()
		require.NoError(t, list(ctx, f))
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1)
		assert.Len(t, s.callsTo("/Login/Login.ashx"), 1)
		assert.Len(t, s.callsTo("/cloud/file/list"), 2)
		saved, ok := m.Get("authorization")
		require.True(t, ok)
		assert.NotEqual(t, old, saved)
		auth, err := parseAuthorization(saved)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(auth.token, "t1|t2|t3|"))
	})

	t.Run("an expired token is renewed before anything is asked for", func(t *testing.T) {
		s, f, ctx := fresh(t)
		s.loginAs(f, testAccount, time.Now().Add(time.Hour))
		s.refreshToken = "n1|n2|n3|" + fmt.Sprint(time.Now().Add(30*24*time.Hour).UnixMilli())
		require.NoError(t, f.ensureAuthorization(ctx, false, 0))
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1)
		assert.Empty(t, s.callsTo("/Login/Login.ashx"))
	})

	t.Run("parallel failures renew once", func(t *testing.T) {
		s, f, ctx := fresh(t)
		s.loginAs(f, testAccount, time.Now().Add(100*24*time.Hour))
		s.refreshToken = "n1|n2|n3|" + fmt.Sprint(time.Now().Add(30*24*time.Hour).UnixMilli())
		s.forgetTokens()
		for i, err := range inParallel(ctx, f) {
			require.NoError(t, err, "worker %d", i)
		}
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1, "one renewal serves everybody")
		calls := len(s.callsTo("/cloud/file/list"))
		assert.GreaterOrEqual(t, calls, workers)
		assert.LessOrEqual(t, calls, 2*workers)
	})

	t.Run("parallel failures which can't be renewed fail once", func(t *testing.T) {
		s, f, ctx := fresh(t)
		s.forgetTokens()
		for i, err := range inParallel(ctx, f) {
			require.Error(t, err, "worker %d", i)
			assert.Contains(t, err.Error(), "no user and pass to log in with", "worker %d", i)
			assert.Contains(t, err.Error(), "登录失效", "the error of the service is reported too, worker %d", i)
		}
		assert.Len(t, s.callsTo("/tellin/authTokenRefresh.do"), 1, "a failed renewal isn't repeated in a hurry")
		assert.Len(t, s.callsTo("/cloud/file/list"), 2*workers, "every request is repeated once")
	})
}

// pointClientsAt makes the Fs the backend makes for a remote, and the
// one the config wizard logs in with, talk to the fake service
func (s *fakeService) pointClientsAt(t *testing.T) {
	previous := newClient
	newClient = func(ctx context.Context, name, root string, m configmap.Mapper, opt *Options) (*Fs, error) {
		f, err := newAuthClient(ctx, name, root, m, opt)
		if err == nil {
			s.pointAt(f)
		}
		return f, err
	}
	t.Cleanup(func() { newClient = previous })
}

// TestNewFsRoot checks what NewFs makes of its root: a folder, a file,
// or something which isn't there (yet)
func TestNewFsRoot(t *testing.T) {
	s := newFakeService(t)
	s.pointClientsAt(t)
	ctx := testContext(t)
	token := "part1|part2|part3|" + fmt.Sprint(time.Now().Add(200*24*time.Hour).UnixMilli())
	s.acceptToken("pc", testAccount, token)
	config := func() configmap.Simple {
		return configmapSimple(map[string]string{
			"type": "yun139", "authorization": basicCredentials("pc", testAccount, token), "user_domain_id": "udid-1",
		})
	}
	dir := s.addFolder(rootID, "dir")
	file := s.addFile(dir.FileID, "file.txt", []byte("content"))

	f, err := NewFs(ctx, "test", "", config())
	require.NoError(t, err)
	require.NotNil(t, f)
	assert.Equal(t, "", f.Root())
	assert.Equal(t, s.srv.URL+"/cloud", f.(*Fs).ep.cloudAPI, "the host of the personal cloud was found")

	f, err = NewFs(ctx, "test", "dir", config())
	require.NoError(t, err)
	assert.Equal(t, "dir", f.Root())

	f, err = NewFs(ctx, "test", "dir/file.txt", config())
	require.ErrorIs(t, err, fs.ErrorIsFile)
	require.NotNil(t, f)
	assert.Equal(t, "dir", f.Root(), "the remote is the folder of the file")
	obj, err := f.NewObject(ctx, "file.txt")
	require.NoError(t, err)
	assert.Equal(t, file.FileID, objectID(obj))
	assert.Equal(t, "content", mustRead(obj, t))

	// What isn't there isn't an error: it may be made yet
	for _, root := range []string{"missing", "missing/deeper", "dir/missing.txt", "missing/missing.txt"} {
		f, err = NewFs(ctx, "test", root, config())
		require.NoError(t, err, root)
		require.NotNil(t, f, root)
		assert.Equal(t, root, f.Root())
	}

	// A saved authorization which doesn't parse is reported
	bad := config()
	bad["authorization"] = "Basic not-a-token"
	_, err = NewFs(ctx, "test", "", bad)
	require.ErrorIs(t, err, errAuthorizationInvalid)
}

// TestUserAgent checks the requests to the cloud say where they come
// from, honouring --user-agent, while the login endpoints always get
// the user agent of the official client they are talked to as
func TestUserAgent(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newLoginFs(t)
	ctx, ci := fs.AddConfig(context.Background())
	ci.LowLevelRetries = 3

	// The default of the binary is still the browser
	ci.UserAgent = "rclone/" + fs.Version
	auth, userDomainID, err := f.login(ctx)
	require.NoError(t, err)
	f.setAuthorization(auth, userDomainID)
	require.NoError(t, f.queryRoutePolicy(ctx))
	assert.Equal(t, apiUserAgent, s.callsTo("/user/route/qryRoutePolicy")[0].header.Get("User-Agent"))

	// An explicit user agent is used for the cloud
	ci.UserAgent = "my-agent/1"
	require.NoError(t, f.queryRoutePolicy(ctx))
	assert.Equal(t, "my-agent/1", s.callsTo("/user/route/qryRoutePolicy")[1].header.Get("User-Agent"))

	// The logins keep the user agents the services expect, whatever
	// --user-agent says
	s.forgetTokens()
	auth, userDomainID, err = f.login(ctx)
	require.NoError(t, err)
	f.setAuthorization(auth, userDomainID)
	last := func(path string) recordedCall {
		calls := s.callsTo(path)
		require.NotEmpty(t, calls)
		return calls[len(calls)-1]
	}
	assert.Equal(t, browserUserAgent, last("/Login/Login.ashx").header.Get("User-Agent"))
	assert.Equal(t, mailUserAgent, last("/mail/setting/s").header.Get("User-Agent"))
	assert.Equal(t, userAPIUserAgent, last("/user/thirdlogin").header.Get("User-Agent"))

	// ... and rclone's default is recognised whatever it is
	assert.True(t, isDefaultRcloneUserAgent(""))
	assert.True(t, isDefaultRcloneUserAgent("rclone/"))
	assert.False(t, isDefaultRcloneUserAgent("my-agent/1"))
}

// TestTokenSnapshot checks the credentials a goroutine has read are
// not changed under its feet when they are renewed
func TestTokenSnapshot(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	before, accountBefore := f.token()
	domainBefore := f.domainID()
	generation := f.tokenGeneration()

	newToken := "n1|n2|n3|" + fmt.Sprint(time.Now().Add(30*24*time.Hour).UnixMilli())
	s.refreshToken = newToken
	s.forgetTokens()
	_, err := f.listAll(ctx, rootID, func(*api.File) bool { return true })
	require.NoError(t, err)

	after, accountAfter := f.token()
	assert.NotEqual(t, before, after)
	assert.Equal(t, accountBefore, accountAfter)
	assert.Equal(t, domainBefore, f.domainID())
	assert.Greater(t, f.tokenGeneration(), generation)
	// Both snapshots still describe what they described
	old, err := parseAuthorization(before)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(old.token, "part1|"))
	assert.Equal(t, basicCredentials("pc", testAccount, newToken), after)
}

// TestConfig follows the questions "rclone config" asks
func TestConfig(t *testing.T) {
	ctx := testContext(t)

	t.Run("no credentials", func(t *testing.T) {
		_, err := Config(ctx, "test", configmapSimple(map[string]string{"type": "yun139"}), fs.ConfigIn{})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "authorization")
	})

	t.Run("an invalid authorization", func(t *testing.T) {
		s := newFakeService(t)
		s.pointClientsAt(t)
		m := configmapSimple(map[string]string{"type": "yun139", "authorization": "not-a-token"})
		out, err := Config(ctx, "test", m, fs.ConfigIn{})
		require.NoError(t, err)
		assert.Equal(t, "authorize", out.State)
		_, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize"})
		require.Error(t, err)
		assert.True(t, errors.Is(err, errAuthorizationInvalid), "%v", err)
		assert.Empty(t, s.calls)
	})

	t.Run("user and pass", func(t *testing.T) {
		s := newFakeService(t)
		s.pointClientsAt(t)
		m := configmapSimple(map[string]string{"type": "yun139", "user": testAccount, "pass": obscure.MustObscure(testPass)})
		out, err := Config(ctx, "test", m, fs.ConfigIn{})
		require.NoError(t, err)
		require.NotNil(t, out)
		assert.Equal(t, "authorize", out.State)

		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize"})
		require.NoError(t, err)
		assert.Nil(t, out, "the configuration is over")
		saved, ok := m.Get("authorization")
		require.True(t, ok)
		auth, err := parseAuthorization(saved)
		require.NoError(t, err)
		assert.True(t, strings.HasPrefix(auth.token, "t1|t2|t3|"))
		assert.Equal(t, "udid-1", mGet(t, m, "user_domain_id"))
		assert.Equal(t, testAccount, mGet(t, m, "user"))
		revealed, err := obscure.Reveal(mGet(t, m, "pass"))
		require.NoError(t, err)
		assert.Equal(t, testPass, revealed, "the password stays obscured in the config")
		assert.Len(t, s.callsTo("/Login/Login.ashx"), 1)
		assert.Len(t, s.callsTo("/user/route/qryRoutePolicy"), 1, "the credentials are checked")
	})

	t.Run("authorization only", func(t *testing.T) {
		s := newFakeService(t)
		s.pointClientsAt(t)
		token := "part1|part2|part3|" + fmt.Sprint(time.Now().Add(200*24*time.Hour).UnixMilli())
		s.acceptToken("pc", testAccount, token)
		// As pasted from the browser: with the prefix and in the
		// flavour of base64 it uses there
		pasted := "Basic " + base64.URLEncoding.EncodeToString([]byte("pc:"+testAccount+":"+token))
		m := configmapSimple(map[string]string{"type": "yun139", "authorization": pasted})
		out, err := Config(ctx, "test", m, fs.ConfigIn{})
		require.NoError(t, err)
		assert.Equal(t, "authorize", out.State)
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize"})
		require.NoError(t, err)
		assert.Nil(t, out)
		assert.Equal(t, basicCredentials("pc", testAccount, token), mGet(t, m, "authorization"), "kept in the form it is sent in")
		assert.Empty(t, s.callsTo("/Login/Login.ashx"))
		assert.Empty(t, s.callsTo("/tellin/authTokenRefresh.do"))
		assert.Len(t, s.callsTo("/user/route/qryRoutePolicy"), 1, "the credentials are checked")
	})

	t.Run("SMS code", func(t *testing.T) {
		s := newFakeService(t)
		s.pointClientsAt(t)
		s.riskCode = "S025"
		m := configmapSimple(map[string]string{"type": "yun139", "user": testAccount, "pass": obscure.MustObscure(testPass)})
		out, err := Config(ctx, "test", m, fs.ConfigIn{})
		require.NoError(t, err)
		require.Equal(t, "authorize", out.State)

		// The login needs a code: ask for it
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize"})
		require.NoError(t, err)
		require.NotNil(t, out)
		assert.Equal(t, "sms", out.State)
		require.NotNil(t, out.Option)
		assert.True(t, out.Option.Sensitive)
		assert.Empty(t, out.Error)
		_, authorized := m.Get("authorization")
		assert.False(t, authorized)

		// A wrong code is asked for again, with the reason
		s.smsCode = "135790"
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "sms", Result: " 000000 "})
		require.NoError(t, err)
		assert.Equal(t, "authorize", out.State)
		assert.Equal(t, "000000", out.Result)
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize", Result: out.Result})
		require.NoError(t, err)
		require.NotNil(t, out)
		assert.Equal(t, "sms", out.State)
		assert.NotEmpty(t, out.Error)
		assert.Contains(t, out.Error, "didn't accept")

		// The right code finishes the configuration
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "sms", Result: "135790"})
		require.NoError(t, err)
		assert.Equal(t, "authorize", out.State)
		out, err = Config(ctx, "test", m, fs.ConfigIn{State: "authorize", Result: out.Result})
		require.NoError(t, err)
		assert.Nil(t, out)
		saved, ok := m.Get("authorization")
		require.True(t, ok)
		assert.True(t, strings.HasPrefix(saved, "cGM6"), "the pc client type and the account are in the credentials")
		_, ok = m.Get("user_domain_id")
		assert.True(t, ok)
	})

	t.Run("unknown state", func(t *testing.T) {
		m := configmapSimple(map[string]string{"user": testAccount, "pass": obscure.MustObscure(testPass)})
		_, err := Config(ctx, "test", m, fs.ConfigIn{State: "nowhere"})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "nowhere")
	})
}

// TestNewFsInvalidToken checks a remote whose saved authorization is
// malformed fails before anything is contacted
func TestNewFsInvalidToken(t *testing.T) {
	_, err := newAuthClient(testContext(t), "test", "", configmapSimple(nil), &Options{ClientType: clientTypeWeb, Authorization: "Basic !!!"})
	require.ErrorIs(t, err, errAuthorizationInvalid)
	_, err = newAuthClient(testContext(t), "test", "", configmapSimple(nil), &Options{ClientType: clientTypeWeb, Authorization: "Basic " + basicCredentials("", testAccount, "a|b|c")})
	require.ErrorIs(t, err, errAuthorizationInvalid, "the client type is part of the credentials")
}

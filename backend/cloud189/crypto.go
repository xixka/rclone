package cloud189

import (
	"bytes"
	"crypto/aes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/url"
	"slices"
	"strings"

	"github.com/rclone/rclone/fs"
)

const (
	defaultWebURL    = "https://cloud.189.cn"
	defaultAuthURL   = "https://open.e.189.cn"
	defaultAPIURL    = "https://api.cloud.189.cn"
	defaultUploadURL = "https://upload.cloud.189.cn"
	defaultReturnURL = "https://m.cloud.189.cn/zhuanti/2020/loginErrorPc/index.html"

	defaultChunkSize = fs.SizeSuffix(10 * fs.Mebi)
	minChunkSize     = fs.SizeSuffix(100 * fs.Kibi)
	maxChunkSize     = fs.SizeSuffix(100 * fs.Mebi)

	sliceBaseSize   int64 = 10 * 1024 * 1024
	singleTierMax   int64 = 999
	extendedTierMax       = 1999
	emptyFileMD5Hex       = "D41D8CD98F00B204E9800998ECF8427E"
)

// encryptRSA encrypts plaintext with a PEM-encoded RSA public key using PKCS#1 v1.5
// and returns the uppercase hexadecimal representation expected by Cloud189's login endpoint.
func encryptRSA(pubKeyPEM, plaintext string) (string, error) {
	keyBytes := strings.TrimSpace(pubKeyPEM)
	if keyBytes == "" {
		return "", errors.New("empty RSA public key")
	}
	if !strings.Contains(keyBytes, "BEGIN") {
		keyBytes = "-----BEGIN PUBLIC KEY-----\n" + keyBytes + "\n-----END PUBLIC KEY-----"
	}
	block, _ := pem.Decode([]byte(keyBytes))
	if block == nil {
		return "", errors.New("failed to decode PEM RSA public key")
	}

	var pub *rsa.PublicKey
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err == nil {
		var ok bool
		pub, ok = parsed.(*rsa.PublicKey)
		if !ok {
			return "", errors.New("public key is not RSA")
		}
	} else {
		pub, err = x509.ParsePKCS1PublicKey(block.Bytes)
		if err != nil {
			return "", fmt.Errorf("failed to parse RSA public key: %w", err)
		}
	}

	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, pub, []byte(plaintext))
	if err != nil {
		return "", fmt.Errorf("RSA encryption failed: %w", err)
	}
	return strings.ToUpper(hex.EncodeToString(encrypted)), nil
}

// encryptSecret encrypts a credential or SMS code and prepends the server-supplied prefix.
func encryptSecret(pubKeyPEM, prefix, plaintext string) (string, error) {
	cipherHex, err := encryptRSA(pubKeyPEM, plaintext)
	if err != nil {
		return "", err
	}
	return prefix + cipherHex, nil
}

// pkcs7Pad appends PKCS#7 padding to src for the given block size.
func pkcs7Pad(src []byte, blockSize int) []byte {
	padLen := blockSize - len(src)%blockSize
	padding := bytes.Repeat([]byte{byte(padLen)}, padLen)
	out := make([]byte, len(src)+padLen)
	copy(out, src)
	copy(out[len(src):], padding)
	return out
}

// encryptAES128ECB encrypts plaintext with AES-128-ECB using the first 16 bytes of secret
// and PKCS#7 padding, returning uppercase hexadecimal output as required for Cloud189 query params.
func encryptAES128ECB(plaintext, secret string) (string, error) {
	if len(secret) < 16 {
		return "", fmt.Errorf("session secret too short for AES-128 key: got %d bytes", len(secret))
	}
	block, err := aes.NewCipher([]byte(secret[:16]))
	if err != nil {
		return "", fmt.Errorf("failed to create AES cipher: %w", err)
	}

	padded := pkcs7Pad([]byte(plaintext), aes.BlockSize)
	out := make([]byte, len(padded))
	for off := 0; off < len(padded); off += aes.BlockSize {
		block.Encrypt(out[off:off+aes.BlockSize], padded[off:off+aes.BlockSize])
	}
	return strings.ToUpper(hex.EncodeToString(out)), nil
}

// encodeSortedParams builds a deterministic key-sorted query string for Cloud189 parameter encryption.
func encodeSortedParams(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	keys := make([]string, 0, len(params))
	for k := range params {
		keys = append(keys, k)
	}
	slices.Sort(keys)

	var buf strings.Builder
	for i, k := range keys {
		if i > 0 {
			buf.WriteByte('&')
		}
		buf.WriteString(k)
		buf.WriteByte('=')
		buf.WriteString(params[k])
	}
	return buf.String()
}

// signHMACSHA1 computes the Cloud189 HMAC-SHA1 request signature as uppercase hex.
func signHMACSHA1(sessionSecret, sessionKey, method, rawURL, gmtDate, encryptedParams string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return "", fmt.Errorf("invalid URL for signing %q: %w", rawURL, err)
	}
	mac := hmac.New(sha1.New, []byte(sessionSecret))
	var buf strings.Builder
	buf.WriteString("SessionKey=")
	buf.WriteString(sessionKey)
	buf.WriteString("&Operate=")
	buf.WriteString(method)
	buf.WriteString("&RequestURI=")
	buf.WriteString(parsed.Path)
	buf.WriteString("&Date=")
	buf.WriteString(gmtDate)
	if encryptedParams != "" {
		buf.WriteString("&params=")
		buf.WriteString(encryptedParams)
	}
	_, _ = mac.Write([]byte(buf.String()))
	return strings.ToUpper(hex.EncodeToString(mac.Sum(nil))), nil
}

// clientSuffixParams returns the standard PC client query parameters appended to API and upload requests.
func clientSuffixParams() url.Values {
	return url.Values{
		"clientType": {clientTypePC},
		"version":    {clientVersion},
		"channelId":  {channelID},
		"rand":       {fmt.Sprintf("%d_%d", mrand.Int64N(1e5), mrand.Int64N(1e10))},
	}
}

// canonicalSliceSize returns Cloud189's standard slice size for a given file size.
//
// Cloud189 enforces strict per-file part count limits:
//   - <= 999 * 10 MiB: 10 MiB
//   - <= 999 * 20 MiB: 20 MiB
//   - larger files:    max(ceil((size / 1999) / 10 MiB), 5) * 10 MiB
func canonicalSliceSize(fileSize int64) int64 {
	if fileSize <= 0 {
		return sliceBaseSize
	}
	if fileSize > sliceBaseSize*2*singleTierMax {
		steps := int64(math.Ceil((float64(fileSize) / extendedTierMax) / float64(sliceBaseSize)))
		if steps < 5 {
			steps = 5
		}
		return steps * sliceBaseSize
	}
	if fileSize > sliceBaseSize*singleTierMax {
		return sliceBaseSize * 2
	}
	return sliceBaseSize
}

// effectiveChunkSize computes the chunk size to use for an upload, honoring configured
// while scaling up to Cloud189's canonical slice size when a large file would exceed part limits.
func effectiveChunkSize(fileSize int64, configured fs.SizeSuffix) int64 {
	chunk := int64(configured)
	if chunk <= 0 {
		chunk = int64(defaultChunkSize)
	}
	if chunk < int64(minChunkSize) {
		chunk = int64(minChunkSize)
	}
	if chunk > int64(maxChunkSize) {
		chunk = int64(maxChunkSize)
	}
	if fileSize <= 0 {
		return sliceBaseSize
	}
	canonical := canonicalSliceSize(fileSize)
	if canonical > chunk && fileSize > chunk*singleTierMax {
		return canonical
	}
	return chunk
}

// uploadPartCount returns the number of parts needed for fileSize at sliceSize.
func uploadPartCount(fileSize, sliceSize int64) int {
	if fileSize <= 0 || sliceSize <= 0 || fileSize <= sliceSize {
		return 1
	}
	return int((fileSize + sliceSize - 1) / sliceSize)
}

// computeSliceDigest computes Cloud189's uppercase sliceMd5 from the ordered per-part uppercase MD5s.
func computeSliceDigest(fileMD5Upper string, partMD5Uppers []string) string {
	if len(partMD5Uppers) <= 1 {
		return fileMD5Upper
	}
	sum := md5.Sum([]byte(strings.Join(partMD5Uppers, "\n")))
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// parseUploadHeaders parses Cloud189's ampersand-delimited requestHeader string into HTTP headers.
func parseUploadHeaders(raw string) map[string]string {
	headers := make(map[string]string)
	for raw != "" {
		var part string
		var found bool
		part, raw, found = strings.Cut(raw, "&")
		if !found {
			raw = ""
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k != "" {
			headers[k] = v
		}
	}
	return headers
}

// generateUserFinger creates a random 10-digit numeric device fingerprint.
func generateUserFinger() string {
	return fmt.Sprintf("%d", mrand.Int64N(9_000_000_000)+1_000_000_000)
}

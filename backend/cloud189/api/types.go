// Package api provides data types and unmarshalers for the China Telecom Cloud189 API.
package api

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// chinaZone is China Standard Time (UTC+8), used by Cloud189 when timestamps omit a timezone.
var chinaZone = time.FixedZone("CST", 8*60*60)

// FlexString unmarshals a JSON number, JSON string, or XML character data into a string.
type FlexString string

// UnmarshalJSON decodes either a JSON string or number into FlexString.
func (s *FlexString) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("null")) {
		*s = ""
		return nil
	}
	if len(data) >= 2 && data[0] == '"' && data[len(data)-1] == '"' {
		var str string
		if err := json.Unmarshal(data, &str); err != nil {
			return err
		}
		*s = FlexString(str)
		return nil
	}
	*s = FlexString(string(data))
	return nil
}

// UnmarshalXML decodes XML character data into FlexString.
func (s *FlexString) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var tok xml.Token
	var err error
	for {
		tok, err = d.Token()
		if err != nil {
			return err
		}
		if cd, ok := tok.(xml.CharData); ok {
			*s = FlexString(strings.TrimSpace(string(cd)))
		}
		if end, ok := tok.(xml.EndElement); ok && end.Name == start.Name {
			return nil
		}
	}
}

// String returns the underlying string value.
func (s FlexString) String() string {
	return string(s)
}

// Time unmarshals Cloud189 timestamps from JSON or XML.
//
// Cloud189 returns several timestamp formats, with or without a trailing timezone offset,
// and occasionally includes Unicode narrow/non-breaking spaces before AM/PM.
type Time time.Time

// UnmarshalJSON decodes a JSON string into Time.
func (t *Time) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if bytes.Equal(data, []byte("null")) || bytes.Equal(data, []byte(`""`)) {
		*t = Time{}
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	return t.parse(s)
}

// UnmarshalXML decodes XML character data into Time.
func (t *Time) UnmarshalXML(d *xml.Decoder, start xml.StartElement) error {
	var buf strings.Builder
	for {
		tok, err := d.Token()
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case xml.CharData:
			buf.Write(v)
		case xml.EndElement:
			if v.Name == start.Name {
				return t.parse(buf.String())
			}
		}
	}
}

// Time returns the standard time.Time value.
func (t Time) Time() time.Time {
	return time.Time(t)
}

// MarshalJSON encodes Time as an RFC3339 JSON string (or empty string when zero).
func (t Time) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return []byte(`""`), nil
	}
	return json.Marshal(time.Time(t).Format(time.RFC3339))
}

// IsZero reports whether the timestamp is unset.
func (t Time) IsZero() bool {
	return time.Time(t).IsZero()
}

var timeLayouts = []string{
	"2006-01-02 15:04:05 -07",
	"Jan 2, 2006 3:04:05 PM -07",
	"Jan 2, 2006, 3:04:05 PM -07",
	time.RFC3339,
	"2006-01-02T15:04:05.000-0700",
}

func (t *Time) parse(raw string) error {
	s := strings.TrimSpace(raw)
	if s == "" {
		*t = Time{}
		return nil
	}
	// Normalize narrow no-break space (U+202F) and non-breaking space (U+00A0) to ASCII space.
	s = strings.ReplaceAll(s, "\u202f", " ")
	s = strings.ReplaceAll(s, "\u00a0", " ")
	s = strings.Trim(s, `"`)
	if s == "" {
		*t = Time{}
		return nil
	}

	candidates := []string{s, s + " +08"}
	var lastErr error
	for _, cand := range candidates {
		for _, layout := range timeLayouts {
			parsed, err := time.ParseInLocation(layout, cand, chinaZone)
			if err == nil {
				*t = Time(parsed)
				return nil
			}
			lastErr = err
		}
	}
	return fmt.Errorf("failed to parse cloud189 time %q: %w", raw, lastErr)
}

// Error represents the error payload formats returned by Cloud189 APIs (JSON and XML).
type Error struct {
	ResCode    FlexString `json:"res_code" xml:"res_code"`
	ResMessage string     `json:"res_message" xml:"res_message"`
	Err        FlexString `json:"error" xml:"error"`
	Code       FlexString `json:"code" xml:"code"`
	Message    string     `json:"message" xml:"message"`
	Msg        string     `json:"msg" xml:"msg"`
	ErrorCode  FlexString `json:"errorCode" xml:"errorCode"`
	ErrorMsg   string     `json:"errorMsg" xml:"errorMsg"`
	StatusCode int        `json:"-" xml:"-"`
}

// Error implements the error interface.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.ResCode != "" && e.ResCode != "0" {
		if e.ResMessage != "" {
			return fmt.Sprintf("res_code=%s: %s", e.ResCode, e.ResMessage)
		}
		return fmt.Sprintf("res_code=%s", e.ResCode)
	}
	if e.Code != "" && e.Code != "0" && e.Code != "SUCCESS" {
		if e.Msg != "" {
			return fmt.Sprintf("code=%s: %s", e.Code, e.Msg)
		}
		if e.Message != "" {
			return fmt.Sprintf("code=%s: %s", e.Code, e.Message)
		}
		return fmt.Sprintf("code=%s", e.Code)
	}
	if e.ErrorCode != "" && e.ErrorCode != "0" {
		if e.ErrorMsg != "" {
			return fmt.Sprintf("errorCode=%s: %s", e.ErrorCode, e.ErrorMsg)
		}
		return fmt.Sprintf("errorCode=%s", e.ErrorCode)
	}
	if e.Err != "" && e.Err != "0" {
		if e.Message != "" {
			return fmt.Sprintf("error=%s: %s", e.Err, e.Message)
		}
		return fmt.Sprintf("error=%s", e.Err)
	}
	if e.StatusCode >= 400 {
		if e.Message != "" {
			return fmt.Sprintf("HTTP error %d: %s", e.StatusCode, e.Message)
		}
		return fmt.Sprintf("HTTP error %d", e.StatusCode)
	}
	return ""
}

// HasError reports whether the payload represents an API error.
func (e *Error) HasError() bool {
	if e == nil {
		return false
	}
	if e.ResCode != "" && e.ResCode != "0" {
		return true
	}
	if e.Code != "" && e.Code != "0" && e.Code != "SUCCESS" {
		return true
	}
	if (e.ErrorCode != "" && e.ErrorCode != "0") || (e.Err != "" && e.Err != "0") {
		return true
	}
	return e.StatusCode >= 400
}

// IsCode reports whether any error code field matches code.
func (e *Error) IsCode(code string) bool {
	if e == nil || code == "" {
		return false
	}
	return e.ResCode.String() == code || e.Code.String() == code || e.ErrorCode.String() == code || e.Err.String() == code
}

// ParseErrorResponse attempts to decode a Cloud189 JSON or XML error payload from body.
func ParseErrorResponse(statusCode int, body []byte) *Error {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		if statusCode >= 400 {
			return &Error{StatusCode: statusCode}
		}
		return nil
	}
	var apiErr Error
	if trimmed[0] == '<' {
		if err := xml.Unmarshal(trimmed, &apiErr); err == nil && apiErr.HasError() {
			apiErr.StatusCode = statusCode
			return &apiErr
		}
	} else {
		if err := json.Unmarshal(trimmed, &apiErr); err == nil && apiErr.HasError() {
			apiErr.StatusCode = statusCode
			return &apiErr
		}
	}
	if statusCode >= 400 {
		return &Error{
			StatusCode: statusCode,
			Message:    string(trimmed),
		}
	}
	return nil
}

// UnescapeName reverses Cloud189's single-quote escaping in file and folder names.
func UnescapeName(name string) string {
	return strings.ReplaceAll(name, `\'`, `'`)
}

// AppConfResponse is returned by /api/logbox/oauth2/appConf.do.
type AppConfResponse struct {
	Result json.RawMessage `json:"result"`
	Msg    string          `json:"msg"`
	Data   struct {
		ParamID     string `json:"paramId"`
		AccountType string `json:"accountType"`
		ReturnURL   string `json:"returnUrl"`
		MailSuffix  string `json:"mailSuffix"`
	} `json:"data"`
}

// Succeeded reports whether the appConf response indicates success.
func (r *AppConfResponse) Succeeded() bool {
	raw := bytes.TrimSpace(r.Result)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return true
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s == "" || s == "0"
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err == nil {
		return n == 0
	}
	return false
}

// EncryptConfResponse is returned by /api/logbox/config/encryptConf.do.
type EncryptConfResponse struct {
	Result int    `json:"result"`
	Msg    string `json:"msg"`
	Data   struct {
		UpSmsOn   string `json:"upSmsOn"`
		Pre       string `json:"pre"`
		PreDomain string `json:"preDomain"`
		PubKey    string `json:"pubKey"`
	} `json:"data"`
}

// LoginResponse is returned by password login and second-device SMS endpoints.
type LoginResponse struct {
	Msg    string `json:"msg"`
	Result int    `json:"result"`
	ToURL  string `json:"toUrl"`
	Mobile string `json:"mobile"`
}

// UserSessionResponse is returned by GET /getSessionForPC.action.
type UserSessionResponse struct {
	ResCode             FlexString `json:"res_code"`
	ResMessage          string     `json:"res_message"`
	LoginName           string     `json:"loginName"`
	KeepAlive           int        `json:"keepAlive"`
	GetFileDiffSpan     int        `json:"getFileDiffSpan"`
	GetUserInfoSpan     int        `json:"getUserInfoSpan"`
	SessionKey          string     `json:"sessionKey"`
	SessionSecret       string     `json:"sessionSecret"`
	FamilySessionKey    string     `json:"familySessionKey"`
	FamilySessionSecret string     `json:"familySessionSecret"`
}

// AppSessionResponse is returned by POST /getSessionForPC.action.
type AppSessionResponse struct {
	UserSessionResponse
	IsSaveName   string `json:"isSaveName"`
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

// RefreshTokenResponse is returned by POST /api/oauth2/refreshToken.do.
type RefreshTokenResponse struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int    `json:"expiresIn"`
	Result       int    `json:"result"`
	Msg          string `json:"msg"`
}

// ErrRefreshTokenFailed is returned when RefreshTokenResponse indicates a failure.
var ErrRefreshTokenFailed = errors.New("refresh token failed")

// HasError reports whether the token refresh response indicates an error.
func (r *RefreshTokenResponse) HasError() bool {
	return r.Result != 0 || r.AccessToken == ""
}

// FamilyInfo describes a single family cloud group.
type FamilyInfo struct {
	Count      int    `json:"count"`
	CreateTime string `json:"createTime"`
	FamilyID   int64  `json:"familyId"`
	RemarkName string `json:"remarkName"`
	Type       int    `json:"type"`
	UseFlag    int    `json:"useFlag"`
	UserRole   int    `json:"userRole"`
}

// FamilyInfoListResponse is returned by /family/manage/getFamilyList.action.
type FamilyInfoListResponse struct {
	FamilyInfoResp []FamilyInfo `json:"familyInfoResp"`
}

// File represents a file entry returned by Cloud189 listing APIs.
type File struct {
	ID         FlexString `json:"id"`
	Name       string     `json:"name"`
	Size       int64      `json:"size"`
	Md5        string     `json:"md5"`
	LastOpTime Time       `json:"lastOpTime"`
	CreateDate Time       `json:"createDate"`
}

// Folder represents a directory entry returned by Cloud189 listing/creation APIs.
type Folder struct {
	ID         FlexString `json:"id"`
	ParentID   FlexString `json:"parentId"`
	Name       string     `json:"name"`
	LastOpTime Time       `json:"lastOpTime"`
	CreateDate Time       `json:"createDate"`
	FileCount  int64      `json:"fileCount"`
}

// ListFilesResponse is returned by /listFiles.action and /family/file/listFiles.action.
type ListFilesResponse struct {
	FileListAO struct {
		Count      int      `json:"count"`
		FileList   []File   `json:"fileList"`
		FolderList []Folder `json:"folderList"`
	} `json:"fileListAO"`
}

// DownloadURLResponse is returned by /getFileDownloadUrl.action.
type DownloadURLResponse struct {
	FileDownloadURL string `json:"fileDownloadUrl"`
}

// RenameResponse is returned by /renameFile.action and /renameFolder.action.
type RenameResponse struct {
	ResCode    FlexString `json:"res_code"`
	ResMessage string     `json:"res_message"`
	CreateDate Time       `json:"createDate"`
	ID         FlexString `json:"id"`
	LastOpTime Time       `json:"lastOpTime"`
	MD5        string     `json:"md5"`
	Name       string     `json:"name"`
	ParentID   FlexString `json:"parentId"`
	Size       int64      `json:"size"`
}

// UserInfoResponse is returned by /getUserInfo.action.
type UserInfoResponse struct {
	ResCode    FlexString `json:"res_code"`
	ResMessage string     `json:"res_message"`
	LoginName  string     `json:"loginName"`
	UserID     FlexString `json:"userId"`
	Nickname   string     `json:"nickname"`
	Capacity   int64      `json:"capacity"`
}

// BatchTaskInfo identifies an item in a Cloud189 batch task request.
type BatchTaskInfo struct {
	FileID      string `json:"fileId"`
	FileName    string `json:"fileName"`
	IsFolder    int    `json:"isFolder"`
	SrcParentID string `json:"srcParentId,omitempty"`
	DealWay     int    `json:"dealWay,omitempty"`
	IsConflict  int    `json:"isConflict,omitempty"`
}

// CreateBatchTaskResponse is returned by /batch/createBatchTask.action.
type CreateBatchTaskResponse struct {
	TaskID string `json:"taskId"`
}

// BatchTaskState is returned by /batch/checkBatchTask.action.
type BatchTaskState struct {
	FailedCount         int          `json:"failedCount"`
	Process             int          `json:"process"`
	SkipCount           int          `json:"skipCount"`
	SubTaskCount        int          `json:"subTaskCount"`
	SuccessedCount      int          `json:"successedCount"`
	SuccessedFileIDList []FlexString `json:"successedFileIdList"`
	TaskID              string       `json:"taskId"`
	TaskStatus          int          `json:"taskStatus"` // 1: init, 2: conflict, 3: running, 4: complete
}

// BatchTaskConflictInfo is returned by /batch/getConflictTaskInfo.action.
type BatchTaskConflictInfo struct {
	SessionKey     string          `json:"sessionKey"`
	TargetFolderID FlexString      `json:"targetFolderId"`
	TaskID         string          `json:"taskId"`
	TaskInfos      []BatchTaskInfo `json:"taskInfos"`
	TaskType       int             `json:"taskType"`
}

// InitMultiUploadResponse is returned by /{person,family}/initMultiUpload.
type InitMultiUploadResponse struct {
	Code string `json:"code"`
	Data struct {
		UploadType     int    `json:"uploadType"`
		UploadHost     string `json:"uploadHost"`
		UploadFileID   string `json:"uploadFileId"`
		FileDataExists int    `json:"fileDataExists"`
	} `json:"data"`
}

// UploadURLData holds the presigned PUT URL and header string for one upload part.
type UploadURLData struct {
	RequestURL    string `json:"requestURL"`
	RequestHeader string `json:"requestHeader"`
}

// UploadURLsResponse is returned by /{person,family}/getMultiUploadUrls.
type UploadURLsResponse struct {
	Code       string                   `json:"code"`
	UploadURLs map[string]UploadURLData `json:"uploadUrls"`
}

// CommitMultiUploadResponse is returned by /{person,family}/commitMultiUploadFile.
type CommitMultiUploadResponse struct {
	Code string `json:"code"`
	File struct {
		UserFileID FlexString `json:"userFileId"`
		FileName   string     `json:"fileName"`
		FileSize   int64      `json:"fileSize"`
		FileMd5    string     `json:"fileMd5"`
		CreateDate Time       `json:"createDate"`
	} `json:"file"`
}

// CreateUploadFileResponse is returned by /createUploadFile.action and /family/file/createFamilyFile.action.
type CreateUploadFileResponse struct {
	UploadFileID   FlexString `json:"uploadFileId"`
	FileUploadURL  string     `json:"fileUploadUrl"`
	FileCommitURL  string     `json:"fileCommitUrl"`
	FileDataExists int        `json:"fileDataExists"`
}

// CommitUploadFileResponse is returned by the rapid upload commit URL (XML or JSON).
type CommitUploadFileResponse struct {
	XMLName    xml.Name   `xml:"file"`
	ID         FlexString `xml:"id" json:"id"`
	Name       string     `xml:"name" json:"name"`
	Size       int64      `xml:"size" json:"size"`
	Md5        string     `xml:"md5" json:"md5"`
	CreateDate Time       `xml:"createDate" json:"createDate"`
}

// CapacityQuota holds storage usage counters.
type CapacityQuota struct {
	FreeSize  int64 `json:"freeSize"`
	TotalSize int64 `json:"totalSize"`
	UsedSize  int64 `json:"usedSize"`
}

// CapacityResponse is returned by /portal/getUserSizeInfo.action.
type CapacityResponse struct {
	ResCode            FlexString    `json:"res_code"`
	ResMessage         string        `json:"res_message"`
	Account            string        `json:"account"`
	CloudCapacityInfo  CapacityQuota `json:"cloudCapacityInfo"`
	FamilyCapacityInfo CapacityQuota `json:"familyCapacityInfo"`
	TotalSize          uint64        `json:"totalSize"`
}

// BoolToInt converts a boolean to the Cloud189 0/1 integer convention.
func BoolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ParseInt64 parses a decimal string or returns 0.
func ParseInt64(s string) int64 {
	n, _ := strconv.ParseInt(s, 10, 64)
	return n
}

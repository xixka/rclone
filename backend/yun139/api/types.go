// Package api has types for the Yun139 (China Mobile cloud drive) API
package api

import "encoding/xml"

// Response is the envelope every JSON endpoint wraps its payload in.
//
// Requests are usually acknowledged with HTTP 200 even when they fail,
// so Success, Code and Message always have to be checked.
type Response struct {
	Success bool   `json:"success"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Result gives access to the envelope of a response struct which
// embeds Response.
func (r *Response) Result() *Response {
	return r
}

// Responder is implemented by all the response structs so the
// envelope can be examined without knowing the concrete type.
type Responder interface {
	Result() *Response
}

// Folder and file types as used in the "type" field of a File and of
// the create requests.
const (
	TypeFolder = "folder"
	TypeFile   = "file"
)

// Thumbnail is a preview image of a file
type Thumbnail struct {
	Style string `json:"style"`
	URL   string `json:"url"`
}

// File is one entry of a directory listing
type File struct {
	FileID     string      `json:"fileId"`
	Name       string      `json:"name"`
	Size       int64       `json:"size"`
	Type       string      `json:"type"`
	CreatedAt  string      `json:"createdAt"`
	UpdatedAt  string      `json:"updatedAt"`
	Thumbnails []Thumbnail `json:"thumbnailUrls"`
}

// IsDir returns true if the entry is a folder
func (f *File) IsDir() bool {
	return f.Type == TypeFolder
}

// PageInfo selects a page of a cursor paginated listing
type PageInfo struct {
	PageCursor string `json:"pageCursor"`
	PageSize   int    `json:"pageSize"`
}

// ListRequest lists the contents of a folder
type ListRequest struct {
	ImageThumbnailStyleList []string `json:"imageThumbnailStyleList"`
	OrderBy                 string   `json:"orderBy"`
	OrderDirection          string   `json:"orderDirection"`
	PageInfo                PageInfo `json:"pageInfo"`
	ParentFileID            string   `json:"parentFileId"`
}

// ListResponse is the reply to a ListRequest
type ListResponse struct {
	Response
	Data struct {
		Items          []File `json:"items"`
		NextPageCursor string `json:"nextPageCursor"`
	} `json:"data"`
}

// GetDownloadURLRequest asks for a download URL of a file
type GetDownloadURLRequest struct {
	FileID string `json:"fileId"`
}

// GetDownloadURLResponse carries the download URL of a file. CDNURL
// should be preferred when CDNSwitch is set.
type GetDownloadURLResponse struct {
	Response
	Data struct {
		URL       string `json:"url"`
		CDNURL    string `json:"cdnUrl"`
		CDNSwitch bool   `json:"cdnSwitch"`
	} `json:"data"`
}

// CreateFolderRequest makes a folder
type CreateFolderRequest struct {
	ParentFileID   string `json:"parentFileId"`
	Name           string `json:"name"`
	Description    string `json:"description"`
	Type           string `json:"type"`
	FileRenameMode string `json:"fileRenameMode"`
}

// CreateResponse describes a file or folder which has just been
// created. Only the fields which are relevant to the caller are
// guaranteed to be present.
type CreateResponse struct {
	Response
	Data struct {
		FileID   string `json:"fileId"`
		FileName string `json:"fileName"`
	} `json:"data"`
}

// UpdateFileRequest renames a file or folder
type UpdateFileRequest struct {
	FileID      string `json:"fileId"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

// FileIDsRequest names the files to trash
type FileIDsRequest struct {
	FileIDs []string `json:"fileIds"`
}

// BatchRequest moves or copies files to another folder
type BatchRequest struct {
	FileIDs        []string `json:"fileIds"`
	ToParentFileID string   `json:"toParentFileId"`
}

// ParallelHashCtx gives the offset of a part within the file
type ParallelHashCtx struct {
	PartOffset int64 `json:"partOffset"`
}

// PartInfo describes one part of an upload
type PartInfo struct {
	PartNumber      int64           `json:"partNumber"`
	PartSize        int64           `json:"partSize"`
	ParallelHashCtx ParallelHashCtx `json:"parallelHashCtx"`
}

// UploadPart is the upload URL of one part
type UploadPart struct {
	PartNumber int    `json:"partNumber"`
	UploadURL  string `json:"uploadUrl"`
}

// CreateUploadRequest starts a stream upload. When the server already
// knows the content hash it creates the file straight away and
// returns no upload URLs.
type CreateUploadRequest struct {
	ContentHash          string     `json:"contentHash,omitempty"`
	ContentHashAlgorithm string     `json:"contentHashAlgorithm,omitempty"`
	ContentType          string     `json:"contentType"`
	ParallelUpload       bool       `json:"parallelUpload"`
	PartInfos            []PartInfo `json:"partInfos"`
	Size                 int64      `json:"size"`
	ParentFileID         string     `json:"parentFileId"`
	Name                 string     `json:"name"`
	Type                 string     `json:"type"`
	FileRenameMode       string     `json:"fileRenameMode"`
}

// CreateUploadResponse is the reply to a CreateUploadRequest
type CreateUploadResponse struct {
	Response
	Data struct {
		FileID      string       `json:"fileId"`
		FileName    string       `json:"fileName"`
		PartInfos   []UploadPart `json:"partInfos"`
		Exist       bool         `json:"exist"`
		RapidUpload bool         `json:"rapidUpload"`
		UploadID    string       `json:"uploadId"`
	} `json:"data"`
}

// AccountInfo identifies the account in requests which need it
type AccountInfo struct {
	Account     string `json:"account"`
	AccountType int    `json:"accountType"`
}

// GetUploadURLRequest asks for the upload URLs of parts which haven't
// been returned by the create request
type GetUploadURLRequest struct {
	FileID            string      `json:"fileId"`
	UploadID          string      `json:"uploadId"`
	PartInfos         []PartInfo  `json:"partInfos"`
	CommonAccountInfo AccountInfo `json:"commonAccountInfo"`
}

// GetUploadURLResponse is the reply to a GetUploadURLRequest
type GetUploadURLResponse struct {
	Response
	Data struct {
		PartInfos []UploadPart `json:"partInfos"`
	} `json:"data"`
}

// CompleteUploadRequest finishes a stream upload
type CompleteUploadRequest struct {
	ContentHash          string `json:"contentHash,omitempty"`
	ContentHashAlgorithm string `json:"contentHashAlgorithm,omitempty"`
	FileID               string `json:"fileId"`
	UploadID             string `json:"uploadId"`
}

// RoutePolicyRequest asks for the regional hosts of the cloud services
type RoutePolicyRequest struct {
	UserInfo struct {
		UserType    int    `json:"userType"`
		AccountType int    `json:"accountType"`
		AccountName string `json:"accountName"`
	} `json:"userInfo"`
	ModAddrType int `json:"modAddrType"`
}

// RoutePolicy is one regional host
type RoutePolicy struct {
	ModName  string `json:"modName"`
	HTTPSURL string `json:"httpsUrl"`
}

// RoutePolicyResponse is the reply to a RoutePolicyRequest
type RoutePolicyResponse struct {
	Response
	Data struct {
		RoutePolicyList []RoutePolicy `json:"routePolicyList"`
	} `json:"data"`
}

// DiskQuotaRequest asks for the disk usage of a user
type DiskQuotaRequest struct {
	UserDomainID string `json:"userDomainId"`
}

// DiskQuotaResponse is the reply to a DiskQuotaRequest. The sizes are
// in MiB.
type DiskQuotaResponse struct {
	Response
	Data struct {
		FreeDiskSize int64 `json:"freeDiskSize"`
		DiskSize     int64 `json:"diskSize"`
	} `json:"data"`
}

// TokenRefreshRequest asks for a new authorization token
type TokenRefreshRequest struct {
	XMLName    xml.Name `xml:"root"`
	Token      string   `xml:"token"`
	Account    string   `xml:"account"`
	ClientType string   `xml:"clienttype"`
}

// TokenRefreshResponse is the reply to a TokenRefreshRequest. Return
// is "0" when the request succeeded.
type TokenRefreshResponse struct {
	XMLName     xml.Name `xml:"root"`
	Return      string   `xml:"return"`
	Token       string   `xml:"token"`
	Expiretime  string   `xml:"expiretime"`
	AccessToken string   `xml:"accessToken"`
	Desc        string   `xml:"desc"`
}

// LoginResult is the decrypted reply of the third party login
type LoginResult struct {
	AuthToken    string `json:"authToken"`
	Account      string `json:"account"`
	UserDomainID string `json:"userDomainId"`
}

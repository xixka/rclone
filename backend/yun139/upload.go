package yun139

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/accounting"
	"github.com/rclone/rclone/fs/chunksize"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/lib/multipart"
	"github.com/rclone/rclone/lib/rest"
)

// Limits of the stream upload
const (
	// defaultUploadChunkSize and largeUploadChunkSize are the automatic
	// part sizes. The service limits the number of parts an upload may
	// have, so large files need large parts.
	defaultUploadChunkSize = 100 * fs.Mebi
	largeUploadCutoff      = 30 * fs.Gibi
	largeUploadChunkSize   = 512 * fs.Mebi

	// minUploadChunkSize and maxUploadChunkSize bound the upload_chunk_size option
	minUploadChunkSize = fs.SizeSuffix(1 * fs.Mebi)
	maxUploadChunkSize = fs.SizeSuffix(2 * fs.Gibi)

	// maxUploadParts is the largest number of parts an upload is made of
	maxUploadParts = 1000

	// uploadURLBatchSize is how many upload URLs are asked for at a time
	uploadURLBatchSize = 100

	// maxUploadSizeWeb and maxUploadSizePC are the single file upload
	// limits which come with the client types
	maxUploadSizeWeb = 50 * fs.Gibi
	maxUploadSizePC  = 500 * fs.Gibi

	// writeLagRetries and writeLagDelay are how long to keep looking for
	// a file in the listings after it has been written: the service
	// takes a moment to show new files. A caller of OpenChunkWriter
	// looks the file up itself afterwards, so it is waited for longer.
	writeLagRetries   = 3
	listingLagRetries = 10
	writeLagDelay     = 500 * time.Millisecond

	// cleanupTimeout bounds the removal of a failed upload
	cleanupTimeout = 30 * time.Second
)

// emptySHA256 is the SHA-256 of empty content
const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

// errUploadURLExpired is returned when the server refuses an upload
// URL because it has run out: the URLs have to be asked for again.
var errUploadURLExpired = errors.New("yun139: upload URL expired")

// checkUploadChunkSize makes sure a configured chunk size is 0, for
// the default, or within the limits of the service
func checkUploadChunkSize(cs fs.SizeSuffix) error {
	if cs != 0 && (cs < minUploadChunkSize || cs > maxUploadChunkSize) {
		return fmt.Errorf("yun139: upload_chunk_size %v is out of range: it must be 0 for the default, or between %v and %v", cs, minUploadChunkSize, maxUploadChunkSize)
	}
	return nil
}

// maxUploadSize returns the largest file which can be uploaded with
// the configured client type
func (f *Fs) maxUploadSize() fs.SizeSuffix {
	if f.opt.ClientType == clientTypePC {
		return maxUploadSizePC
	}
	return maxUploadSizeWeb
}

// uploadChunkSize returns the size of the parts of an upload of size
// bytes, honouring the fs.ChunkOption hints in options
func (f *Fs) uploadChunkSize(src fs.ObjectInfo, size int64, options []fs.OpenOption) (chunkSize int64) {
	chunkSize = int64(f.opt.UploadChunkSize)
	for _, option := range options {
		if chunkOption, ok := option.(*fs.ChunkOption); ok && chunkOption.ChunkSize > 0 {
			chunkSize = chunkOption.ChunkSize
		}
	}
	if chunkSize == 0 {
		// Automatic: pick the smallest part size which keeps the
		// number of parts reasonable for the size of the file
		if size >= int64(largeUploadCutoff) {
			chunkSize = int64(largeUploadChunkSize)
		} else {
			chunkSize = int64(defaultUploadChunkSize)
		}
	}
	chunkSize = min(max(chunkSize, int64(minUploadChunkSize)), int64(maxUploadChunkSize))
	// Enlarge the parts if the file wouldn't fit in the number of
	// parts the service allows
	chunkSize = int64(chunksize.Calculator(src, size, maxUploadParts, fs.SizeSuffix(chunkSize)))
	// Never reserve more memory for a part than the file is big
	if size > 0 && chunkSize > size {
		chunkSize = size
	}
	return chunkSize
}

// uploadPartCount returns the number of parts of size bytes uploaded
// in parts of chunkSize bytes. It is always at least one, as the
// service expects a part even for an empty file.
func uploadPartCount(size, chunkSize int64) int {
	return int(max((size+chunkSize-1)/chunkSize, 1))
}

// uploadSource is the source of an upload with the size and the
// SHA-256 of the content already worked out, so that neither has to
// be computed again.
type uploadSource struct {
	fs.ObjectInfo
	size   int64
	sha256 string
}

// Size returns the size worked out for the content
func (s *uploadSource) Size() int64 {
	return s.size
}

// Hash returns the hash worked out for the content
func (s *uploadSource) Hash(ctx context.Context, t hash.Type) (string, error) {
	if t == hash.SHA256 && s.sha256 != "" {
		return s.sha256, nil
	}
	return s.ObjectInfo.Hash(ctx, t)
}

// sourceSHA256 returns the SHA-256 of the content of src if the source
// knows it, or "" if it doesn't
func sourceSHA256(ctx context.Context, src fs.ObjectInfo) (string, error) {
	return src.Hash(ctx, hash.SHA256)
}

// sha256Hex returns the SHA-256 of what can be read from in
func sha256Hex(in io.Reader) (sum string, err error) {
	h := sha256.New()
	_, err = io.Copy(h, in)
	if err != nil {
		return "", fmt.Errorf("yun139: failed to read the content to hash it: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// hashSeekable returns the SHA-256 of the content of in, and rewinds
// in afterwards, if in can be rewound. ok is false if it can't.
func hashSeekable(in io.Reader) (sum string, ok bool, err error) {
	raw, _ := accounting.UnWrapAccounting(in)
	seeker, canSeek := raw.(io.ReadSeeker)
	if !canSeek {
		return "", false, nil
	}
	sum, err = sha256Hex(seeker)
	if err != nil {
		return "", false, err
	}
	if _, err = seeker.Seek(0, io.SeekStart); err != nil {
		return "", false, fmt.Errorf("yun139: failed to rewind the content after hashing it: %w", err)
	}
	return sum, true, nil
}

// spool copies in to a temporary file so that its size and its
// SHA-256, if wanted, can be found before anything is uploaded. The
// file is returned rewound; the caller has to close and remove it.
func spool(in io.Reader, wantHash bool) (file *os.File, size int64, sum string, err error) {
	file, err = os.CreateTemp("", "rclone-yun139-")
	if err != nil {
		return nil, 0, "", fmt.Errorf("yun139: failed to make temporary file for the content: %w", err)
	}
	defer func() {
		if err != nil {
			_ = file.Close()
			_ = os.Remove(file.Name())
		}
	}()
	var writers []io.Writer
	var h = sha256.New()
	if wantHash {
		writers = append(writers, h)
	}
	writers = append(writers, file)
	size, err = io.Copy(io.MultiWriter(writers...), in)
	if err != nil {
		return nil, 0, "", fmt.Errorf("yun139: failed to read the content: %w", err)
	}
	if _, err = file.Seek(0, io.SeekStart); err != nil {
		return nil, 0, "", fmt.Errorf("yun139: failed to rewind the temporary file: %w", err)
	}
	if wantHash {
		sum = hex.EncodeToString(h.Sum(nil))
	}
	return file, size, sum, nil
}

// uploadSourceInfo works out the size and, unless rapid upload is
// switched off, the SHA-256 of the content of in, which the upload
// protocol needs before any data is sent.
//
// The content is read from the source if the source knows the hash,
// or hashed on the way through if in can be rewound afterwards, or
// spooled to a temporary file as a last resort.
//
// It returns the source with the size and the hash filled in, the
// reader to upload from and a function to call when the upload is over.
func (f *Fs) uploadSourceInfo(ctx context.Context, src fs.ObjectInfo, in io.Reader) (srcInfo *uploadSource, rd io.Reader, cleanup func(), err error) {
	cleanup = func() {}
	srcInfo = &uploadSource{ObjectInfo: src, size: src.Size()}

	needHash := f.opt.RapidUpload
	if needHash && srcInfo.size == 0 {
		srcInfo.sha256 = emptySHA256
		return srcInfo, in, cleanup, nil
	}
	if needHash && srcInfo.size > 0 {
		if sum, hashErr := sourceSHA256(ctx, src); hashErr == nil && sum != "" {
			srcInfo.sha256 = sum
			return srcInfo, in, cleanup, nil
		}
	}
	if !needHash && srcInfo.size >= 0 {
		return srcInfo, in, cleanup, nil
	}
	if needHash && srcInfo.size >= 0 {
		sum, ok, hashErr := hashSeekable(in)
		if hashErr != nil {
			return nil, nil, nil, hashErr
		}
		if ok {
			srcInfo.sha256 = sum
			return srcInfo, in, cleanup, nil
		}
	}

	file, size, sum, err := spool(in, needHash)
	if err != nil {
		return nil, nil, nil, err
	}
	cleanup = func() {
		_ = file.Close()
		_ = os.Remove(file.Name())
	}
	srcInfo.size, srcInfo.sha256 = size, sum
	return srcInfo, file, cleanup, nil
}

// chunkWriterSource returns a chunk writer which has already been
// opened, so that multipart.UploadMultipart can drive it
type chunkWriterSource struct {
	info   fs.ChunkWriterInfo
	writer fs.ChunkWriter
}

// OpenChunkWriter returns the chunk writer the source was made with
func (s chunkWriterSource) OpenChunkWriter(context.Context, string, fs.ObjectInfo, ...fs.OpenOption) (fs.ChunkWriterInfo, fs.ChunkWriter, error) {
	return s.info, s.writer, nil
}

// ------------------------------------------------------------
// Fs

// OpenChunkWriter returns the chunk size and a ChunkWriter to upload
// src to remote with the stream upload protocol.
//
// The size and the SHA-256 of the content have to be known before
// anything is sent, so the source has to provide them: Update spools
// the content when it can't, which is why uploads should go through
// Put rather than this method.
//
// Pass in the remote and the src object
// You can also use options to hint at the desired chunk size
func (f *Fs) OpenChunkWriter(ctx context.Context, remote string, src fs.ObjectInfo, options ...fs.OpenOption) (info fs.ChunkWriterInfo, writer fs.ChunkWriter, err error) {
	// Create the directory for the object if it doesn't exist
	o, leaf, directoryID, err := f.createObject(ctx, remote)
	if err != nil {
		return info, nil, err
	}
	cw, err := f.openChunkWriter(ctx, o, leaf, directoryID, src, options)
	if err != nil {
		return info, nil, err
	}
	cw.foundByCaller = true
	return cw.chunkWriterInfo(), cw, nil
}

// openChunkWriter starts the upload of src, which goes into the folder
// with the ID directoryID under the name leaf (both as rclone names
// them), for the object o, whose metadata it fills in when the upload
// is closed.
//
// The checks which can be made before anything is sent happen here,
// so that no upload is started which can't succeed.
func (f *Fs) openChunkWriter(ctx context.Context, o *Object, leaf, directoryID string, src fs.ObjectInfo, options []fs.OpenOption) (cw *chunkWriter, err error) {
	leaf = f.opt.Enc.FromStandardName(leaf)

	size := src.Size()
	if size < 0 {
		return nil, errors.New("yun139: can't upload a file of unknown size")
	}
	if fs.SizeSuffix(size) > f.maxUploadSize() {
		return nil, fmt.Errorf("yun139: can't upload %v: the %s client type is limited to %v per file, see the client_type option", fs.SizeSuffix(size), f.opt.ClientType, f.maxUploadSize())
	}

	// The hash lets the server create the file straight away when it
	// already has the content: without it every byte has to be sent
	sum := ""
	if f.opt.RapidUpload {
		var hashErr error
		sum, hashErr = src.Hash(ctx, hash.SHA256)
		if hashErr != nil || sum == "" {
			// Tell operations.Copy to fall back to the single stream
			// path, where the content is read to hash it
			why := "doesn't provide one"
			if hashErr != nil {
				why = "failed to provide one: " + hashErr.Error()
			}
			return nil, fmt.Errorf("%w: yun139 needs the SHA-256 of the content before uploading it and %v %s", fs.ErrorRangeIgnored, src.Fs(), why)
		}
	}

	cw, err = f.newChunkWriter(ctx, o, leaf, directoryID, size, sum, f.uploadChunkSize(src, size, options))
	if err != nil {
		return nil, err
	}
	fs.Debugf(f, "Created upload of %d parts of at most %v for %q", cw.numParts, fs.SizeSuffix(cw.chunkSize), cw.leaf)
	return cw, nil
}

// newChunkWriter creates an upload task for a file and returns the
// chunkWriter driving it
func (f *Fs) newChunkWriter(ctx context.Context, o *Object, leaf, directoryID string, size int64, sum string, chunkSize int64) (*chunkWriter, error) {
	cw := &chunkWriter{
		f:         f,
		o:         o,
		leaf:      leaf,
		dirID:     directoryID,
		size:      size,
		sha256:    sum,
		chunkSize: chunkSize,
		numParts:  uploadPartCount(size, chunkSize),
		urls:      make(map[int]string),
	}
	// The create request returns the URLs of the first batch of parts;
	// the rest are asked for when they are needed
	batchEnd := min(cw.numParts, uploadURLBatchSize)
	req := api.CreateUploadRequest{
		ContentType:    "application/octet-stream",
		ParallelUpload: false,
		PartInfos:      cw.partInfos(1, batchEnd),
		Size:           size,
		ParentFileID:   directoryID,
		Name:           leaf,
		Type:           api.TypeFile,
		// The server renames the file if there is one of the same
		// name already; the old file is replaced once the upload
		// has succeeded, so that it survives a failed upload
		FileRenameMode: "auto_rename",
	}
	if sum != "" {
		req.ContentHash = sum
		req.ContentHashAlgorithm = "SHA256"
	}
	var resp api.CreateUploadResponse
	err := f.callJSON(ctx, f.ep.cloudAPI+"/file/create", false, &req, &resp)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to create upload of %q: %w", leaf, err)
	}
	cw.fileID = resp.Data.FileID
	cw.fileName = resp.Data.FileName
	cw.uploadID = resp.Data.UploadID
	cw.exist = resp.Data.Exist
	cw.rapid = resp.Data.RapidUpload
	if cw.fileID == "" {
		return nil, fmt.Errorf("yun139: failed to create upload of %q: the server didn't say which file it is", leaf)
	}
	// The URLs of the first batch come with the create
	if n := len(resp.Data.PartInfos); n > 0 {
		cw.urls, err = matchUploadURLs(1, n, resp.Data.PartInfos)
		if err != nil {
			return nil, fmt.Errorf("yun139: failed to create upload of %q: %w", leaf, err)
		}
		cw.fetched = n
	}
	switch {
	case cw.exist:
		fs.Debugf(cw.o, "The server already has a file %q with this content", cw.leaf)
	case cw.rapid:
		fs.Debugf(cw.o, "The server created %q from the content hash", cw.leaf)
	}
	return cw, nil
}

// ------------------------------------------------------------
// chunkWriter

// chunkWriter uploads the parts of a file with the stream upload
// protocol. It implements fs.ChunkWriter and is driven by
// multipart.UploadMultipart.
//
// Part number N (counting from 1) is uploaded with a PUT to a URL the
// server hands out for it. The URLs are issued in batches and run out
// after a while, in which case they are asked for again.
type chunkWriter struct {
	f         *Fs
	o         *Object // the object being written
	leaf      string  // name of the file as sent to the API
	dirID     string  // ID of the folder the file goes into
	size      int64   // size of the file
	sha256    string  // SHA-256 of the content, "" if rapid upload is off
	chunkSize int64   // size of the parts
	numParts  int     // number of parts, at least 1

	fileID   string // ID of the upload task
	fileName string // name the server stored the file under
	uploadID string
	exist    bool // a file with the same name and content was already there
	rapid    bool // the server made the file from the hash alone

	// foundByCaller is set when the caller of OpenChunkWriter looks the
	// file up in the listing itself after the upload
	foundByCaller bool

	mu        sync.Mutex     // guards the fields below
	urls      map[int]string // upload URLs of the parts by part number
	fetched   int            // the upload URLs of parts 1..fetched have been issued
	uploaded  int            // number of parts uploaded
	completed bool           // the upload has been completed: nothing left to abort
	closed    bool
}

// chunkWriterInfo describes how the chunkWriter likes to be called
func (cw *chunkWriter) chunkWriterInfo() fs.ChunkWriterInfo {
	// Only ever reserve as much memory as the file is big
	chunkSize := cw.chunkSize
	if cw.size > 0 && chunkSize > cw.size {
		chunkSize = cw.size
	}
	return fs.ChunkWriterInfo{
		ChunkSize:         chunkSize,
		Concurrency:       cw.f.uploadConcurrency(),
		LeavePartsOnError: false,
	}
}

// needsUpload returns false if the server has already made the file
// and there is nothing left to transfer
func (cw *chunkWriter) needsUpload() bool {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	return cw.fetched > 0
}

// partInfos describes the parts first..last for a request
func (cw *chunkWriter) partInfos(first, last int) []api.PartInfo {
	parts := make([]api.PartInfo, 0, last-first+1)
	for n := first; n <= last; n++ {
		parts = append(parts, api.PartInfo{
			PartNumber:      int64(n),
			PartSize:        cw.partSize(n),
			ParallelHashCtx: api.ParallelHashCtx{PartOffset: cw.partOffset(n)},
		})
	}
	return parts
}

// partOffset returns the offset of a part within the file
func (cw *chunkWriter) partOffset(partNumber int) int64 {
	return int64(partNumber-1) * cw.chunkSize
}

// partSize returns the size of a part: the last one may be shorter
func (cw *chunkWriter) partSize(partNumber int) int64 {
	return min(cw.chunkSize, cw.size-cw.partOffset(partNumber))
}

// matchUploadURLs checks that parts holds an upload URL for each of
// the parts first..last and returns the URLs by part number
func matchUploadURLs(first, last int, parts []api.UploadPart) (map[int]string, error) {
	if len(parts) != last-first+1 {
		return nil, fmt.Errorf("yun139: got %d upload URLs for parts %d-%d", len(parts), first, last)
	}
	urls := make(map[int]string, len(parts))
	for _, part := range parts {
		switch {
		case part.PartNumber < first || part.PartNumber > last:
			return nil, fmt.Errorf("yun139: got an upload URL for part %d when parts %d-%d were asked for", part.PartNumber, first, last)
		case part.UploadURL == "":
			return nil, fmt.Errorf("yun139: got no upload URL for part %d", part.PartNumber)
		case urls[part.PartNumber] != "":
			return nil, fmt.Errorf("yun139: got two upload URLs for part %d", part.PartNumber)
		}
		urls[part.PartNumber] = part.UploadURL
	}
	return urls, nil
}

// fetchURLs asks the server for the upload URLs of the parts first..last
func (cw *chunkWriter) fetchURLs(ctx context.Context, first, last int) (map[int]string, error) {
	_, account := cw.f.token()
	req := api.GetUploadURLRequest{
		FileID:            cw.fileID,
		UploadID:          cw.uploadID,
		PartInfos:         cw.partInfos(first, last),
		CommonAccountInfo: api.AccountInfo{Account: account, AccountType: 1},
	}
	var resp api.GetUploadURLResponse
	err := cw.f.callJSON(ctx, cw.f.ep.cloudAPI+"/file/getUploadUrl", false, &req, &resp)
	if err != nil {
		return nil, fmt.Errorf("yun139: failed to get upload URLs for parts %d-%d: %w", first, last, err)
	}
	return matchUploadURLs(first, last, resp.Data.PartInfos)
}

// partURL returns the upload URL of a part, asking the server for the
// URLs of the batch of parts it belongs to if they haven't been issued
//
// Call with mu held
func (cw *chunkWriter) partURL(ctx context.Context, partNumber int) (string, error) {
	for {
		if uploadURL := cw.urls[partNumber]; uploadURL != "" {
			return uploadURL, nil
		}
		if cw.fetched >= cw.numParts {
			return "", fmt.Errorf("yun139: got no upload URL for part %d", partNumber)
		}
		first, last := cw.fetched+1, min(cw.fetched+uploadURLBatchSize, cw.numParts)
		urls, err := cw.fetchURLs(ctx, first, last)
		if err != nil {
			return "", err
		}
		for n, uploadURL := range urls {
			cw.urls[n] = uploadURL
		}
		cw.fetched = last
	}
}

// renewURLs asks for fresh upload URLs for the parts from partNumber
// to the end of its batch, which were issued at the same time and so
// are likely to have run out together
//
// Call with mu held
func (cw *chunkWriter) renewURLs(ctx context.Context, partNumber int) error {
	batchEnd := min(((partNumber-1)/uploadURLBatchSize+1)*uploadURLBatchSize, cw.numParts)
	urls, err := cw.fetchURLs(ctx, partNumber, batchEnd)
	if err != nil {
		return err
	}
	for n, uploadURL := range urls {
		cw.urls[n] = uploadURL
	}
	return nil
}

// isExpiredUploadURL returns true if err means the server refused an
// upload URL because it has run out
func isExpiredUploadURL(err error) bool {
	var apiErr *apiError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden {
		return false
	}
	// The object storage behind the URLs reports XML errors, which
	// the error handler keeps in the body
	body := apiErr.Body
	return strings.Contains(body, ">RequestExpired<") ||
		(strings.Contains(body, ">AccessDenied<") && strings.Contains(body, "Request has expired"))
}

// putPart uploads one part with a PUT to its upload URL
func (cw *chunkWriter) putPart(ctx context.Context, uploadURL string, size int64, body io.ReadSeeker) (err error) {
	opts := rest.Opts{
		Method:        "PUT",
		RootURL:       uploadURL,
		Body:          body,
		ContentType:   "application/octet-stream",
		ContentLength: &size,
		NoResponse:    true,
		ExtraHeaders: map[string]string{
			"Origin":  "https://yun.139.com",
			"Referer": "https://yun.139.com/",
		},
	}
	err = cw.f.pacer.Call(func() (bool, error) {
		if _, err := body.Seek(0, io.SeekStart); err != nil {
			return false, fmt.Errorf("yun139: failed to rewind part: %w", err)
		}
		resp, err := cw.f.srv.Call(ctx, &opts)
		// Renewing the URL is up to the caller, not the pacer
		if isExpiredUploadURL(err) {
			return false, errUploadURLExpired
		}
		return cw.f.shouldRetry(ctx, resp, err)
	})
	if err != nil {
		return fmt.Errorf("yun139: failed to upload part to %s: %w", redactURL(uploadURL), err)
	}
	return nil
}

// redactURL hides the query of an upload URL, which is its credential
func redactURL(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i] + "?..."
	}
	return u
}

// WriteChunk will write chunk number with reader bytes, where chunk number >= 0
func (cw *chunkWriter) WriteChunk(ctx context.Context, chunkNumber int, reader io.ReadSeeker) (bytesWritten int64, err error) {
	partNumber := chunkNumber + 1
	if partNumber < 1 || partNumber > cw.numParts {
		return 0, fserrors.NoRetryError(fmt.Errorf("yun139: got part %d but the upload has %d parts", partNumber, cw.numParts))
	}
	// The part has to be exactly as big as was declared when the
	// upload was created
	size, err := reader.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, fmt.Errorf("yun139: failed to find the size of part %d: %w", partNumber, err)
	}
	if expected := cw.partSize(partNumber); size != expected {
		return 0, fserrors.NoRetryError(fmt.Errorf("yun139: part %d is %d bytes but should be %d bytes: %w", partNumber, size, expected, io.ErrUnexpectedEOF))
	}
	if !cw.needsUpload() {
		// The server made the file from its hash, so the part is
		// only read to be thrown away
		return size, nil
	}

	cw.mu.Lock()
	uploadURL, err := cw.partURL(ctx, partNumber)
	cw.mu.Unlock()
	if err != nil {
		return 0, err
	}

	err = cw.putPart(ctx, uploadURL, size, reader)
	if errors.Is(err, errUploadURLExpired) {
		// The URL ran out: get a fresh one for the rest of the batch too
		fs.Debugf(cw.o, "The upload URL of part %d has run out: getting new ones", partNumber)
		cw.mu.Lock()
		err = cw.renewURLs(ctx, partNumber)
		cw.mu.Unlock()
		if err != nil {
			return 0, err
		}
		cw.mu.Lock()
		uploadURL, err = cw.partURL(ctx, partNumber)
		cw.mu.Unlock()
		if err != nil {
			return 0, err
		}
		err = cw.putPart(ctx, uploadURL, size, reader)
	}
	if err != nil {
		return 0, fmt.Errorf("yun139: failed to upload part %d: %w", partNumber, err)
	}
	cw.mu.Lock()
	cw.uploaded++
	cw.mu.Unlock()
	return size, nil
}

// resolveConflict gives the file its intended name when the server
// stored it under another one because a file of that name existed
// already: the new file takes the place of the old one, which is put
// in the recycle bin once the new one is in place, see replaceFile.
//
// Call with mu held
func (cw *chunkWriter) resolveConflict(ctx context.Context) error {
	if cw.fileName == cw.leaf || cw.fileID == "" {
		return nil
	}
	fs.Debugf(cw.o, "The server stored the upload as %q because %q existed already: replacing the old file", cw.fileName, cw.leaf)
	oldID, err := cw.f.findFileID(ctx, cw.dirID, cw.leaf, cw.fileID)
	if err != nil {
		return err
	}
	_, err = cw.f.replaceFile(ctx, cw.dirID, oldID, cw.fileID, cw.leaf, true)
	return err
}

// finish reads the metadata of the uploaded file into the object. If
// the listing hasn't caught up with the upload yet the file is
// described from what the upload told us instead.
//
// The file is looked up by its ID rather than by its name: the name it
// was given may have been taken until a moment ago, and the listing
// may still show the file which was replaced.
//
// Call with mu held
func (cw *chunkWriter) finish(ctx context.Context) error {
	attempts := writeLagRetries
	if cw.foundByCaller {
		attempts = listingLagRetries
	}
	var info *api.File
	err := waitUntil(ctx, attempts, writeLagDelay, func() (bool, error) {
		var err error
		info, err = cw.f.fileByID(ctx, cw.dirID, cw.fileID)
		if err != nil {
			return false, fmt.Errorf("yun139: couldn't read the metadata of the uploaded %q: %w", cw.leaf, err)
		}
		return info != nil, nil
	})
	if err != nil {
		return err
	}
	if info != nil {
		err = cw.o.setMetaData(info)
		if err != nil {
			return err
		}
	} else {
		fs.Debugf(cw.o, "The uploaded file isn't in the listing yet: using the details of the upload")
		cw.o.id, cw.o.size, cw.o.modTime, cw.o.hasMetaData = cw.fileID, cw.size, time.Now(), true
	}
	// The listing doesn't return hashes, but the file has the content
	// which was hashed: the server checks the hash when the upload is
	// completed and makes the file from it on a rapid upload
	cw.o.sha256 = cw.sha256
	return nil
}

// Close complete chunked writer finalising the file.
func (cw *chunkWriter) Close(ctx context.Context) (err error) {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.closed {
		return nil
	}
	if cw.fetched > 0 {
		// Parts were handed out, so all of them have been uploaded
		// and the upload has to be completed
		if cw.uploaded != cw.numParts {
			return fmt.Errorf("yun139: uploaded %d of %d parts of %q", cw.uploaded, cw.numParts, cw.leaf)
		}
		req := api.CompleteUploadRequest{
			FileID:   cw.fileID,
			UploadID: cw.uploadID,
		}
		if cw.sha256 != "" {
			req.ContentHash = cw.sha256
			req.ContentHashAlgorithm = "SHA256"
		}
		err = cw.f.callJSON(ctx, cw.f.ep.cloudAPI+"/file/complete", false, &req, nil)
		if err != nil {
			return fmt.Errorf("yun139: failed to complete the upload of %q: %w", cw.leaf, err)
		}
	}
	cw.completed = true
	err = cw.resolveConflict(ctx)
	if err != nil {
		return err
	}
	cw.closed = true
	return cw.finish(ctx)
}

// Abort chunk write
//
// It throws away an upload which hasn't been completed. The service
// has no call to cancel an upload task, so the file, which a rapid
// upload may have made already, is put in the recycle bin.
func (cw *chunkWriter) Abort(ctx context.Context) error {
	cw.mu.Lock()
	defer cw.mu.Unlock()
	if cw.closed || cw.completed || cw.fileID == "" || cw.exist {
		// Nothing is left behind, or what the ID refers to was there already
		return nil
	}
	cw.closed = true
	// Clean up even if the transfer was cancelled
	cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupTimeout)
	defer cancel()
	err := cw.f.trash(cleanupCtx, []string{cw.fileID})
	if err != nil {
		fs.Debugf(cw.o, "Failed to remove the abandoned upload: %v", err)
	}
	return nil
}

// ------------------------------------------------------------
// Object

// Update the object with the contents of the io.Reader, modTime and size
//
// If existing is set then it updates the object rather than creating a new one.
//
// The new object may have been created if an error is returned
func (o *Object) Update(ctx context.Context, in io.Reader, src fs.ObjectInfo, options ...fs.OpenOption) (err error) {
	remote := o.remote
	// Create the directory for the object if it doesn't exist
	leaf, directoryID, err := o.fs.dirCache.FindPath(ctx, remote, true)
	if err != nil {
		return err
	}

	// The upload protocol needs the size and the hash of the content
	// before any data is sent
	srcInfo, in, cleanup, err := o.fs.uploadSourceInfo(ctx, src, in)
	if err != nil {
		return err
	}
	defer cleanup()

	cw, err := o.fs.openChunkWriter(ctx, o, leaf, directoryID, srcInfo, options)
	if err != nil {
		return err
	}
	if !cw.needsUpload() {
		// The server already had the content, so there is nothing to transfer
		return cw.Close(ctx)
	}
	_, err = multipart.UploadMultipart(ctx, srcInfo, in, multipart.UploadMultipartOptions{
		Open: chunkWriterSource{info: cw.chunkWriterInfo(), writer: cw},
	})
	if err != nil {
		return err
	}
	return nil
}

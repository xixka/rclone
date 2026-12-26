package yun139

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rclone/rclone/backend/yun139/api"
	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/fserrors"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fs/object"
	"github.com/rclone/rclone/lib/pool"
	"github.com/rclone/rclone/lib/random"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// putCalls returns the uploads of the parts, in the order they arrived
func (s *fakeService) putCalls() []recordedCall {
	s.mu.Lock()
	defer s.mu.Unlock()
	var calls []recordedCall
	for _, call := range s.calls {
		if strings.HasPrefix(call.path, "/part/") {
			calls = append(calls, call)
		}
	}
	return calls
}

// partTrace describes the uploads of the parts as "path:content"
func partTrace(calls []recordedCall) []string {
	var trace []string
	for _, call := range calls {
		trace = append(trace, strings.TrimPrefix(call.path, "/part/")+":"+string(call.body))
	}
	return trace
}

// names returns the names of the entries of a folder
func (s *fakeService) names(dirID string) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.namesLocked(dirID)
}

// namesLocked returns the names of the entries of a folder, in order;
// call with mu held
func (s *fakeService) namesLocked(dirID string) []string {
	var names []string
	for _, file := range s.dirs[dirID] {
		names = append(names, file.Name)
	}
	sort.Strings(names)
	return names
}

// sourceInfoSize is the ObjectInfo of a file of the given size and hash
func sourceInfoSize(remote string, size int64, sum string) fs.ObjectInfo {
	return object.NewStaticObjectInfo(remote, fstestTime(), size, false, map[hash.Type]string{hash.SHA256: sum}, nil)
}

// objectID returns the ID of an object the backend made
func objectID(obj fs.Object) string {
	o, ok := obj.(*Object)
	require.True(&testing.T{}, ok, "%T is not a yun139 object", obj)
	return o.ID()
}

// setChunkSize sets the upload chunk size for a test
func setChunkSize(t *testing.T, f *Fs, size fs.SizeSuffix) {
	_, err := f.SetUploadChunkSize(size)
	require.NoError(t, err)
}

// TestUploadChunkSizes checks how the size of the parts is chosen
func TestUploadChunkSizes(t *testing.T) {
	f := &Fs{opt: &Options{}}
	src := sourceInfo("file", "", nil)
	const mib = 1024 * 1024
	for _, tc := range []struct {
		configured fs.SizeSuffix
		size       int64
		want       int64
		why        string
	}{
		{0, 0, int64(defaultUploadChunkSize), "the default"},
		{0, 5 * mib, 5 * mib, "never more than the file is big"},
		{0, 100 * mib, 100 * mib, "the default"},
		{0, 101 * mib, 100 * mib, "the default"},
		{0, int64(largeUploadCutoff) - 1, int64(defaultUploadChunkSize), "the default"},
		{0, int64(largeUploadCutoff), int64(largeUploadChunkSize), "big files get big parts"},
		{0, 100 * int64(fs.Gibi), int64(largeUploadChunkSize), "big files get big parts"},
		{10 * mib, 25 * mib, 10 * mib, "what was configured"},
		{100 * mib, 25 * mib, 25 * mib, "never more than the file is big"},
		{16 * mib, 400 * int64(fs.Mebi), 16 * mib, "what was configured"},
		{1 * mib, 2000 * mib, 2 * mib, "enlarged to stay within 1000 parts"},
		{1 * mib, 5000*mib + 1, 6 * mib, "enlarged to stay within 1000 parts"},
		{300 * fs.Kibi, int64(500 * fs.Kibi), int64(500 * fs.Kibi), "not less than the minimum, nor more than the file"},
		{300 * fs.Kibi, 5 * mib, int64(minUploadChunkSize), "not less than the minimum"},
		{4 * fs.Gibi, 10 * int64(fs.Gibi), int64(maxUploadChunkSize), "not more than the maximum"},
	} {
		f.opt.UploadChunkSize = tc.configured
		got := f.uploadChunkSize(src, tc.size, nil)
		assert.Equal(t, tc.want, got, "chunk size for a %d byte file with upload_chunk_size %v: %s", tc.size, tc.configured, tc.why)
	}
	// A hint is honoured, within the limits
	got := f.uploadChunkSize(src, 500*int64(fs.Mebi), []fs.OpenOption{&fs.ChunkOption{ChunkSize: 5 * mib}})
	assert.Equal(t, int64(5*mib), got)
	got = f.uploadChunkSize(src, 500*int64(fs.Mebi), []fs.OpenOption{&fs.ChunkOption{ChunkSize: 1000}})
	assert.Equal(t, int64(minUploadChunkSize), got)

	// The number of parts is at least one
	assert.Equal(t, 1, uploadPartCount(0, 100))
	assert.Equal(t, 1, uploadPartCount(100, 100))
	assert.Equal(t, 2, uploadPartCount(101, 100))

	// The option is validated
	for _, bad := range []fs.SizeSuffix{1, 1000 * fs.Kibi, 3 * fs.Gibi} {
		assert.Error(t, checkUploadChunkSize(bad), "%v", bad)
	}
	for _, good := range []fs.SizeSuffix{0, minUploadChunkSize, maxUploadChunkSize} {
		assert.NoError(t, checkUploadChunkSize(good), "%v", good)
	}
	old, err := f.SetUploadChunkSize(16 * fs.Mebi)
	require.NoError(t, err)
	assert.Equal(t, fs.SizeSuffix(4*fs.Gibi), old)
	_, err = f.SetUploadChunkSize(1)
	assert.Error(t, err)
}

// TestUpload checks the whole sequence of a stream upload: creating
// the upload, uploading the parts and completing the upload
func TestUpload(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	setChunkSize(t, f, minUploadChunkSize)

	// Two and a bit parts
	contents := random.String(2*int(minUploadChunkSize) + 100)
	obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("dir/big.bin", contents, nil))
	require.NoError(t, err)
	assert.Equal(t, "dir/big.bin", obj.Remote())
	assert.Equal(t, int64(len(contents)), obj.Size())
	sum, err := obj.Hash(ctx, hash.SHA256)
	require.NoError(t, err)
	assert.Equal(t, sha256Of(contents), sum)
	assert.Equal(t, "file2", objectID(obj))

	// The folder is made first, then the upload is created
	creates := s.callsTo("/cloud/file/create")
	require.Len(t, creates, 2)
	var create api.CreateUploadRequest
	require.NoError(t, json.Unmarshal(creates[1].body, &create))
	assert.Equal(t, sha256Of(contents), create.ContentHash)
	assert.Equal(t, "SHA256", create.ContentHashAlgorithm)
	assert.Equal(t, int64(len(contents)), create.Size)
	assert.Equal(t, "big.bin", create.Name)
	assert.Equal(t, api.TypeFile, create.Type)
	assert.Equal(t, "auto_rename", create.FileRenameMode)
	assert.Equal(t, "folder1", create.ParentFileID)
	require.Len(t, create.PartInfos, 3)
	for i, part := range create.PartInfos {
		assert.Equal(t, int64(i+1), part.PartNumber, "part %d", i+1)
		assert.Equal(t, int64(i)*int64(minUploadChunkSize), part.ParallelHashCtx.PartOffset, "part %d", i+1)
	}
	assert.Equal(t, int64(minUploadChunkSize), create.PartInfos[1].PartSize)
	assert.Equal(t, int64(100), create.PartInfos[2].PartSize)

	// Every part is PUT to its URL with the right bytes and headers
	puts := s.putCalls()
	require.Len(t, puts, 3)
	want := []string{
		"upload2/1:" + contents[:minUploadChunkSize],
		"upload2/2:" + contents[minUploadChunkSize:2*int64(minUploadChunkSize)],
		"upload2/3:" + contents[2*int64(minUploadChunkSize):],
	}
	assert.Equal(t, want, partTrace(puts))
	for _, put := range puts {
		assert.Equal(t, "PUT", put.method)
		assert.Equal(t, "application/octet-stream", put.header.Get("Content-Type"))
		assert.Equal(t, "https://yun.139.com", put.header.Get("Origin"))
		assert.Equal(t, "https://yun.139.com/", put.header.Get("Referer"))
		assert.Empty(t, put.header.Get("Authorization"), "the upload URL carries its own credential")
		assert.Empty(t, put.header.Get("Mcloud-Sign"))
	}

	// The upload is completed with the hash
	completes := s.callsTo("/cloud/file/complete")
	require.Len(t, completes, 1)
	var complete api.CompleteUploadRequest
	require.NoError(t, json.Unmarshal(completes[0].body, &complete))
	assert.Equal(t, api.CompleteUploadRequest{
		ContentHash: sha256Of(contents), ContentHashAlgorithm: "SHA256",
		FileID: "file2", UploadID: "upload2",
	}, complete)
	assert.Empty(t, s.callsTo("/cloud/file/getUploadUrl"), "the first batch of URLs comes with the create")
	assert.Empty(t, s.callsTo("/cloud/recyclebin/batchTrash"), "a successful upload is left alone")

	// The file is in the listing and can be read back
	assert.Equal(t, []string{"big.bin"}, s.names("folder1"))
	in, err := obj.Open(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	assert.Equal(t, contents, string(data))

	// Uploading an empty file is a single empty part
	obj, err = f.Put(ctx, strings.NewReader(""), sourceInfo("dir/empty.bin", "", nil))
	require.NoError(t, err)
	assert.Equal(t, int64(0), obj.Size())
	sum, err = obj.Hash(ctx, hash.SHA256)
	require.NoError(t, err)
	assert.Equal(t, emptySHA256, sum)
	creates = s.callsTo("/cloud/file/create")
	require.Len(t, creates, 3)
	require.NoError(t, json.Unmarshal(creates[2].body, &create))
	assert.Equal(t, emptySHA256, create.ContentHash)
	assert.Equal(t, int64(0), create.Size)
	require.Len(t, create.PartInfos, 1)
	assert.Equal(t, int64(0), create.PartInfos[0].PartSize)
	assert.Equal(t, int64(0), create.PartInfos[0].ParallelHashCtx.PartOffset)
	puts = s.putCalls()
	require.Len(t, puts, 4)
	assert.Equal(t, "", string(puts[3].body))
	assert.Equal(t, "/part/upload3/1", puts[3].path)
	assert.Len(t, s.callsTo("/cloud/file/complete"), 2)

	// Uploading over a file which is there replaces it
	obj, err = f.Put(ctx, strings.NewReader("bye"), sourceInfo("dir/big.bin", "bye", nil))
	require.NoError(t, err)
	assert.Equal(t, "file4", objectID(obj))
	assert.ElementsMatch(t, []string{"big.bin", "empty.bin"}, s.names("folder1"))
}

// TestUploadSources checks the ways the size and the hash of the
// content are found before the upload starts
func TestUploadSources(t *testing.T) {
	contents := random.String(300 * 1024)
	sum := sha256Of(contents)
	src := func(size int64, hashes map[hash.Type]string) fs.ObjectInfo {
		return object.NewStaticObjectInfo("file.bin", fstestTime(), size, false, hashes, nil)
	}
	ctx := testContext(t)

	t.Run("from the source", func(t *testing.T) {
		f := &Fs{opt: &Options{RapidUpload: true}}
		// A reader which must not be read
		info, rd, cleanup, err := f.uploadSourceInfo(ctx, src(int64(len(contents)), map[hash.Type]string{hash.SHA256: sum}), failingReader{})
		require.NoError(t, err)
		defer cleanup()
		assert.Equal(t, int64(len(contents)), info.Size())
		got, err := info.Hash(ctx, hash.SHA256)
		require.NoError(t, err)
		assert.Equal(t, sum, got)
		_, err = rd.Read(make([]byte, 1))
		assert.Error(t, err, "the reader should have been handed through unread")
	})

	t.Run("by rewinding", func(t *testing.T) {
		f := &Fs{opt: &Options{RapidUpload: true}}
		in := strings.NewReader(contents)
		info, rd, cleanup, err := f.uploadSourceInfo(ctx, src(int64(len(contents)), nil), in)
		require.NoError(t, err)
		defer cleanup()
		got, err := info.Hash(ctx, hash.SHA256)
		require.NoError(t, err)
		assert.Equal(t, sum, got)
		assert.Same(t, in, rd, "the reader handed in is uploaded from")
		// The reader has been rewound
		data, err := io.ReadAll(rd)
		require.NoError(t, err)
		assert.Equal(t, contents, string(data))
	})

	t.Run("by spooling", func(t *testing.T) {
		f := &Fs{opt: &Options{RapidUpload: true}}
		// A reader of unknown size which can't be rewound
		in := io.NopCloser(strings.NewReader(contents))
		info, rd, cleanup, err := f.uploadSourceInfo(ctx, src(-1, nil), in)
		require.NoError(t, err)
		defer cleanup()
		assert.Equal(t, int64(len(contents)), info.Size())
		got, err := info.Hash(ctx, hash.SHA256)
		require.NoError(t, err)
		assert.Equal(t, sum, got)
		file, ok := rd.(*os.File)
		require.True(t, ok, "the content should be spooled to a file, got %T", rd)
		data, err := io.ReadAll(file)
		require.NoError(t, err)
		assert.Equal(t, contents, string(data))
		// The file is removed once the upload is over
		name := file.Name()
		cleanup()
		_, err = os.Stat(name)
		assert.True(t, errors.Is(err, os.ErrNotExist), "the temporary file should be removed: %v", err)
	})

	t.Run("without a hash", func(t *testing.T) {
		// With rapid upload switched off nothing is read up front, and
		// the size of an unknown stream is still found by spooling it
		f := &Fs{opt: &Options{}}
		info, rd, cleanup, err := f.uploadSourceInfo(ctx, src(int64(len(contents)), nil), failingReader{})
		require.NoError(t, err)
		defer cleanup()
		assert.Equal(t, int64(len(contents)), info.Size())
		assert.Equal(t, failingReader{}, rd)
		_, err = info.Hash(ctx, hash.SHA256)
		assert.Error(t, err, "no hash is known")

		in := io.NopCloser(strings.NewReader(contents))
		info, rd, cleanup, err = f.uploadSourceInfo(ctx, src(-1, nil), in)
		require.NoError(t, err)
		defer cleanup()
		assert.Equal(t, int64(len(contents)), info.Size())
		_, ok := rd.(*os.File)
		assert.True(t, ok, "got %T", rd)
	})

	t.Run("an empty file", func(t *testing.T) {
		f := &Fs{opt: &Options{RapidUpload: true}}
		info, rd, cleanup, err := f.uploadSourceInfo(ctx, src(0, nil), failingReader{})
		require.NoError(t, err)
		defer cleanup()
		got, err := info.Hash(ctx, hash.SHA256)
		require.NoError(t, err)
		assert.Equal(t, emptySHA256, got)
		assert.Equal(t, failingReader{}, rd)
	})
}

// failingReader fails as soon as it is read
type failingReader struct{}

// Read always fails
func (failingReader) Read([]byte) (int, error) {
	return 0, errors.New("must not be read")
}

// TestUploadRapidAndExist checks the cases where the server makes the
// file without any content being transferred
func TestUploadRapidAndExist(t *testing.T) {
	ctx := testContext(t)

	for _, tc := range []struct {
		name     string
		rapid    bool
		exist    bool
		existing bool   // a file of that name is there already
		wantID   string // the ID the new object should have
	}{
		{"rapid upload", true, false, false, "file1"},
		{"rapid upload over an existing file", true, false, true, "file2"},
		{"same file already there", false, true, true, "file1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeService(t)
			s.rapidUpload, s.exist = tc.rapid, tc.exist
			f, _ := s.newFs(t, nil)
			var oldID string
			if tc.existing {
				oldID = s.addFile(rootID, "same.bin", []byte("old contents")).FileID
			}
			contents := "new contents"
			// The content must not be read: nothing is transferred
			obj, err := f.Put(ctx, failingReader{}, sourceInfo("same.bin", contents, map[hash.Type]string{hash.SHA256: sha256Of(contents)}))
			require.NoError(t, err)
			assert.Equal(t, "same.bin", obj.Remote())
			assert.Equal(t, tc.wantID, objectID(obj))
			assert.Empty(t, s.putCalls(), "nothing should be uploaded")
			assert.Empty(t, s.callsTo("/cloud/file/complete"), "nothing to complete")
			switch {
			case tc.rapid:
				assert.Equal(t, int64(len(contents)), obj.Size())
			case tc.exist:
				assert.Equal(t, int64(len("old contents")), obj.Size())
			}
			if tc.rapid && tc.existing {
				// The old file gives way to the new one
				rename := s.callsTo("/cloud/file/update")
				require.Len(t, rename, 2)
				var first, second api.UpdateFileRequest
				require.NoError(t, json.Unmarshal(rename[0].body, &first))
				require.NoError(t, json.Unmarshal(rename[1].body, &second))
				assert.Equal(t, oldID, first.FileID)
				assert.NotEqual(t, "same.bin", first.Name, "the old file is renamed out of the way")
				assert.Equal(t, api.UpdateFileRequest{FileID: tc.wantID, Name: "same.bin"}, second)
				trash := s.callsTo("/cloud/recyclebin/batchTrash")
				require.Len(t, trash, 1)
				assert.JSONEq(t, `{"fileIds":["`+oldID+`"]}`, string(trash[0].body))
				assert.Equal(t, []string{"same.bin"}, s.names(rootID))
			} else {
				assert.Empty(t, s.callsTo("/cloud/file/update"))
				assert.Empty(t, s.callsTo("/cloud/recyclebin/batchTrash"), "nothing to clean up")
			}
		})
	}
}

// TestUploadAbort checks what an abandoned upload leaves behind: the
// file the upload made, unless it was there already
func TestUploadAbort(t *testing.T) {
	for _, tc := range []struct {
		name    string
		rapid   bool
		exist   bool
		trashed bool
	}{
		{"partly uploaded", false, false, true},
		{"made by a rapid upload", true, false, true},
		{"a file which was there already", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newFakeService(t)
			s.rapidUpload, s.exist = tc.rapid, tc.exist
			f, _ := s.newFs(t, nil)
			if tc.exist {
				_ = s.addFile(rootID, "file.bin", []byte("the same content"))
			}
			_, writer, err := f.OpenChunkWriter(testContext(t), "file.bin", sourceInfoSize("file.bin", 10, sha256Of("x")))
			require.NoError(t, err)
			require.NoError(t, writer.Abort(testContext(t)))
			require.NoError(t, writer.Abort(testContext(t)))
			trash := s.callsTo("/cloud/recyclebin/batchTrash")
			if !tc.trashed {
				assert.Empty(t, trash)
				return
			}
			require.Len(t, trash, 1)
			assert.JSONEq(t, `{"fileIds":["file1"]}`, string(trash[0].body))
		})
	}
}

// TestUploadExpiredURL checks that parts whose upload URL has run out
// are uploaded again with a new one
func TestUploadExpiredURL(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	setChunkSize(t, f, minUploadChunkSize)
	contents := random.String(2*int(minUploadChunkSize) + 100)
	s.expiredParts[2] = true

	obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("big.bin", contents, nil))
	require.NoError(t, err)
	assert.Equal(t, int64(len(contents)), obj.Size())

	// The URLs from part 2 to the end of the batch are asked for again, once
	urls := s.callsTo("/cloud/file/getUploadUrl")
	require.Len(t, urls, 1)
	var req api.GetUploadURLRequest
	require.NoError(t, json.Unmarshal(urls[0].body, &req))
	assert.Equal(t, "file1", req.FileID)
	assert.Equal(t, "upload1", req.UploadID)
	assert.Equal(t, api.AccountInfo{Account: testAccount, AccountType: 1}, req.CommonAccountInfo)
	require.Len(t, req.PartInfos, 2)
	assert.Equal(t, int64(2), req.PartInfos[0].PartNumber)
	assert.Equal(t, int64(3), req.PartInfos[1].PartNumber)
	assert.Equal(t, int64(minUploadChunkSize), req.PartInfos[0].PartSize)
	assert.Equal(t, int64(100), req.PartInfos[1].PartSize)

	// Part 2 was refused, then uploaded with the new URL
	puts := s.putCalls()
	require.Len(t, puts, 4)
	trace := partTrace(puts)
	assert.Equal(t, "upload1/1:"+contents[:int64(minUploadChunkSize)], trace[0])
	assert.Equal(t, "upload1/2:"+contents[int64(minUploadChunkSize):2*int64(minUploadChunkSize)], trace[1])
	assert.Equal(t, "upload1/2:"+contents[int64(minUploadChunkSize):2*int64(minUploadChunkSize)], trace[2])
	assert.Equal(t, "upload1/3:"+contents[2*int64(minUploadChunkSize):], trace[3])

	// The whole file made it
	in, err := obj.Open(ctx)
	require.NoError(t, err)
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	assert.Equal(t, contents, string(data))
}

// TestUploadPartURLBatches checks the upload URLs of a file with more
// parts than are handed out at a time are fetched a batch at a time
func TestUploadPartURLBatches(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)

	// An upload of 250 parts of 1 KiB, created directly so that the
	// part size can be smaller than upload_chunk_size allows
	const size = 250 * 1024
	cw, err := f.newChunkWriter(ctx, &Object{fs: f, remote: "many.bin"}, "many.bin", rootID, size, sha256Of("x"), 1024)
	require.NoError(t, err)
	assert.Equal(t, 250, cw.numParts)

	// The create asks for the first batch only
	creates := s.callsTo("/cloud/file/create")
	require.Len(t, creates, 1)
	var create api.CreateUploadRequest
	require.NoError(t, json.Unmarshal(creates[0].body, &create))
	require.Len(t, create.PartInfos, uploadURLBatchSize)
	assert.Equal(t, int64(uploadURLBatchSize), create.PartInfos[len(create.PartInfos)-1].PartNumber)
	assert.Len(t, cw.urls, uploadURLBatchSize, "the create hands out the first batch")
	assert.Equal(t, int64(1024), cw.chunkWriterInfo().ChunkSize)

	// URLs beyond the first batch are fetched in batches of 100
	cw.mu.Lock()
	first, err := cw.partURL(ctx, 205)
	cw.mu.Unlock()
	require.NoError(t, err)
	assert.Equal(t, s.partURL("upload1", 205), first)
	urls := s.callsTo("/cloud/file/getUploadUrl")
	require.Len(t, urls, 2)
	for i, want := range [][2]int{{101, 200}, {201, 250}} {
		var req api.GetUploadURLRequest
		require.NoError(t, json.Unmarshal(urls[i].body, &req))
		assert.Equal(t, int64(want[0]), req.PartInfos[0].PartNumber)
		assert.Equal(t, int64(want[1]), req.PartInfos[len(req.PartInfos)-1].PartNumber)
		assert.Len(t, req.PartInfos, want[1]-want[0]+1)
	}

	// Parts which have a URL already don't ask for more
	cw.mu.Lock()
	_, err = cw.partURL(ctx, 42)
	cw.mu.Unlock()
	require.NoError(t, err)
	assert.Len(t, s.callsTo("/cloud/file/getUploadUrl"), 2)

	// Abandoning the upload trashes it, and only once
	require.NoError(t, cw.Abort(ctx))
	require.NoError(t, cw.Abort(ctx))
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	assert.JSONEq(t, `{"fileIds":["file1"]}`, string(trash[0].body))
}

// TestMatchUploadURLs checks the upload URLs handed out are the ones
// which were asked for
func TestMatchUploadURLs(t *testing.T) {
	urls, err := matchUploadURLs(1, 2, []api.UploadPart{{PartNumber: 1, UploadURL: "a"}, {PartNumber: 2, UploadURL: "b"}})
	require.NoError(t, err)
	assert.Equal(t, map[int]string{1: "a", 2: "b"}, urls)
	for _, parts := range [][]api.UploadPart{
		{{PartNumber: 1, UploadURL: "a"}},                                  // one is missing
		{{PartNumber: 1, UploadURL: "a"}, {PartNumber: 1, UploadURL: "b"}}, // one is there twice
		{{PartNumber: 1, UploadURL: "a"}, {PartNumber: 3, UploadURL: "b"}}, // one wasn't asked for
		{{PartNumber: 1, UploadURL: "a"}, {PartNumber: 2}},                 // one has no URL
	} {
		_, err := matchUploadURLs(1, 2, parts)
		assert.Error(t, err, "%v", parts)
	}
}

// TestExpiredUploadURL checks how a refused upload URL is told from
// other failures, and that its credential isn't logged
func TestExpiredUploadURL(t *testing.T) {
	apiErr := func(status int, body string) error {
		return fmt.Errorf("wrapped: %w", &apiError{Status: status, Body: body})
	}
	assert.True(t, isExpiredUploadURL(apiErr(403, "<Error><Code>RequestExpired</Code></Error>")))
	assert.True(t, isExpiredUploadURL(apiErr(403, "<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>")))
	assert.False(t, isExpiredUploadURL(apiErr(403, "<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>")))
	assert.False(t, isExpiredUploadURL(apiErr(500, "<Error><Code>RequestExpired</Code></Error>")))
	assert.False(t, isExpiredUploadURL(errors.New("RequestExpired")))
	assert.Equal(t, "https://host/path?...", redactURL("https://host/path?sig=secret"))
	assert.Equal(t, "https://host/path", redactURL("https://host/path"))
}

// TestUploadLimits checks the checks made before an upload starts
func TestUploadLimits(t *testing.T) {
	s := newFakeService(t)
	opt := &Options{ClientType: clientTypeWeb, RapidUpload: true, Enc: defaultEncoding}
	f, _ := s.newFs(t, opt)
	ctx := testContext(t)

	_, _, err := f.OpenChunkWriter(ctx, "unknown.bin", object.NewStaticObjectInfo("unknown.bin", fstestTime(), -1, false, nil, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unknown size")

	// The source has to know the hash, or the single stream path is asked for
	_, _, err = f.OpenChunkWriter(ctx, "nohash.bin", object.NewStaticObjectInfo("nohash.bin", fstestTime(), 10, false, nil, nil))
	require.ErrorIs(t, err, fs.ErrorRangeIgnored)

	// The web client can't upload more than 50 GiB
	tooBig := int64(maxUploadSizeWeb) + 1
	_, _, err = f.OpenChunkWriter(ctx, "big.bin", sourceInfoSize("big.bin", tooBig, sha256Of("x")))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "50Gi")
	assert.Empty(t, s.callsTo("/cloud/file/create"))

	// The pc client can
	opt.ClientType = clientTypePC
	_, writer, err := f.OpenChunkWriter(ctx, "big.bin", sourceInfoSize("big.bin", tooBig, sha256Of("x")))
	require.NoError(t, err)
	cw := writer.(*chunkWriter)
	assert.Equal(t, int64(largeUploadChunkSize), cw.chunkSize)
	assert.Equal(t, int64(largeUploadChunkSize), cw.chunkWriterInfo().ChunkSize)
	// The create asks for the first 100 parts of 512 MiB
	creates := s.callsTo("/cloud/file/create")
	require.Len(t, creates, 1)
	var create api.CreateUploadRequest
	require.NoError(t, json.Unmarshal(creates[0].body, &create))
	require.Len(t, create.PartInfos, 100)
	assert.Equal(t, int64(largeUploadChunkSize), create.PartInfos[0].PartSize)
	assert.Equal(t, int64(largeUploadChunkSize)*99, create.PartInfos[99].ParallelHashCtx.PartOffset)
	require.NoError(t, writer.Abort(ctx))

	// Switching rapid upload off leaves the hash out of the requests
	opt.ClientType = clientTypeWeb
	opt.RapidUpload = false
	setChunkSize(t, f, minUploadChunkSize)
	contents := random.String(1000)
	obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("plain.bin", contents, nil))
	require.NoError(t, err)
	creates = s.callsTo("/cloud/file/create")
	require.Len(t, creates, 2)
	var plain api.CreateUploadRequest
	require.NoError(t, json.Unmarshal(creates[1].body, &plain))
	assert.Equal(t, "", plain.ContentHash)
	assert.Equal(t, "", plain.ContentHashAlgorithm)
	assert.NotContains(t, string(creates[1].body), "contentHash", "the hash shouldn't be sent at all")
	completes := s.callsTo("/cloud/file/complete")
	require.Len(t, completes, 1)
	assert.JSONEq(t, `{"fileId":"file2","uploadId":"upload2"}`, string(completes[0].body))
	assert.Equal(t, int64(len(contents)), obj.Size())
	sum, err := obj.Hash(ctx, hash.SHA256)
	require.NoError(t, err)
	assert.Equal(t, "", sum, "the hash of the content isn't recorded")
	assert.Equal(t, sha256Of(contents), sha256Of(mustRead(obj, t)))
}

// mustRead returns the content of an object
func mustRead(obj fs.Object, t *testing.T) string {
	in, err := obj.Open(testContext(t))
	require.NoError(t, err)
	data, err := io.ReadAll(in)
	require.NoError(t, err)
	require.NoError(t, in.Close())
	return string(data)
}

// TestUploadFailureAborts checks that an upload which fails part way
// is cleaned up and its error reported
func TestUploadFailureAborts(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	setChunkSize(t, f, minUploadChunkSize)
	s.putFailures = 1000 // every part fails
	contents := random.String(2 * int(minUploadChunkSize))
	_, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("bad.bin", contents, nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "part 1")
	assert.Contains(t, err.Error(), "HTTP 500")
	assert.Empty(t, s.callsTo("/cloud/file/complete"), "a failed upload isn't completed")
	// The part is tried as often as --low-level-retries says, then the
	// upload is abandoned without trying the other parts
	assert.Len(t, s.putCalls(), 3)
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	assert.JSONEq(t, `{"fileIds":["file1"]}`, string(trash[0].body))

	// When the service takes the parts but refuses to complete the
	// upload, it is abandoned too
	s.completeFailures = 1000
	s.putFailures = 0
	_, err = f.Put(ctx, strings.NewReader("small"), sourceInfo("bad.bin", "small", nil))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "complete")
	trash = s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 2)
	assert.JSONEq(t, `{"fileIds":["file2"]}`, string(trash[1].body))
}

// TestUploadConflict checks that a file which the server stored under
// another name because the name was taken takes the name over
func TestUploadConflict(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	old := s.addFile(rootID, "taken.bin", []byte("old contents"))
	contents := "new contents"

	obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("taken.bin", contents, nil))
	require.NoError(t, err)
	assert.Equal(t, "taken.bin", obj.Remote())
	assert.Equal(t, int64(len(contents)), obj.Size())

	// The old file is renamed out of the way, trashed, and the new
	// file takes the name
	updates := s.callsTo("/cloud/file/update")
	require.Len(t, updates, 2)
	var first, second api.UpdateFileRequest
	require.NoError(t, json.Unmarshal(updates[0].body, &first))
	require.NoError(t, json.Unmarshal(updates[1].body, &second))
	assert.Equal(t, old.FileID, first.FileID)
	assert.True(t, strings.HasPrefix(first.Name, "taken.bin."), "the old file is renamed out of the way: %q", first.Name)
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	assert.JSONEq(t, `{"fileIds":["`+old.FileID+`"]}`, string(trash[0].body))
	assert.Equal(t, api.UpdateFileRequest{FileID: "file2", Name: "taken.bin"}, second)
	assert.Equal(t, "file2", objectID(obj))
	assert.Equal(t, contents, mustRead(obj, t))

	assert.Equal(t, []string{"taken.bin"}, s.names(rootID))
}

// TestWriteChunkChecks checks WriteChunk refuses what doesn't fit the upload
func TestWriteChunkChecks(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	contents := "0123456789"
	// Parts of 4 bytes, created directly as upload_chunk_size has a
	// minimum of 1 MiB
	cw, err := f.newChunkWriter(ctx, &Object{fs: f, remote: "file.bin"}, "file.bin", rootID, int64(len(contents)), sha256Of(contents), 4)
	require.NoError(t, err)
	assert.Equal(t, 3, cw.numParts)
	assert.Equal(t, []int64{4, 4, 2}, []int64{cw.partSize(1), cw.partSize(2), cw.partSize(3)})
	assert.Equal(t, int64(8), cw.partOffset(3))

	// Parts are counted from 0 and have to exist
	_, err = cw.WriteChunk(ctx, 3, pool.NewRW(pool.Global()))
	require.Error(t, err)
	assert.True(t, fserrors.IsNoRetryError(err), "%v", err)
	_, err = cw.WriteChunk(ctx, -1, strings.NewReader(contents[:4]))
	require.Error(t, err)
	assert.True(t, fserrors.IsNoRetryError(err), "%v", err)

	// A part has to be as big as it was declared
	_, err = cw.WriteChunk(ctx, 0, strings.NewReader("abc"))
	require.Error(t, err)
	assert.True(t, fserrors.IsNoRetryError(err), "a wrong sized part must not be retried: %v", err)
	_, err = cw.WriteChunk(ctx, 2, strings.NewReader("9"))
	require.Error(t, err, "the last part is two bytes")

	// A part which is right is uploaded
	n, err := cw.WriteChunk(ctx, 0, strings.NewReader(contents[:4]))
	require.NoError(t, err)
	assert.Equal(t, int64(4), n)
	assert.Equal(t, []string{"upload1/1:0123"}, partTrace(s.putCalls()))

	// An upload which isn't complete can't be closed
	require.Error(t, cw.Close(ctx))
	assert.Empty(t, s.callsTo("/cloud/file/complete"))
	// ... and is cleaned up when it is abandoned
	require.NoError(t, cw.Abort(ctx))
	trash := s.callsTo("/cloud/recyclebin/batchTrash")
	require.Len(t, trash, 1)
	assert.JSONEq(t, `{"fileIds":["file1"]}`, string(trash[0].body))

	// The whole upload works when it is driven as multipart does
	cw, err = f.newChunkWriter(ctx, &Object{fs: f, remote: "file.bin"}, "file.bin", rootID, int64(len(contents)), sha256Of(contents), 4)
	require.NoError(t, err)
	for i, part := range []string{contents[:4], contents[4:8], contents[8:]} {
		_, err = cw.WriteChunk(ctx, i, strings.NewReader(part))
		require.NoError(t, err)
	}
	require.NoError(t, cw.Close(ctx))
	assert.Equal(t, "file2", cw.o.ID())
	assert.Equal(t, sha256Of(contents), cw.o.sha256)
	assert.Len(t, s.putCalls(), 4)
}

// TestUploadUnknownSizeAndPutStream checks the streaming upload path
func TestUploadUnknownSizeAndPutStream(t *testing.T) {
	s := newFakeService(t)
	f, _ := s.newFs(t, nil)
	ctx := testContext(t)
	setChunkSize(t, f, minUploadChunkSize)
	contents := random.String(1000)

	// The size isn't known and the stream can't be rewound: the
	// content is spooled to a file first
	obj, err := f.PutStream(ctx, io.NopCloser(strings.NewReader(contents)), object.NewStaticObjectInfo("stream.bin", fstestTime(), -1, false, nil, nil))
	require.NoError(t, err)
	assert.Equal(t, int64(len(contents)), obj.Size())
	sum, err := obj.Hash(ctx, hash.SHA256)
	require.NoError(t, err)
	assert.Equal(t, sha256Of(contents), sum)
	assert.Equal(t, contents, mustRead(obj, t))

	// Updating an existing file replaces it
	contents2 := "the second version, a bit longer"
	obj, err = f.Put(ctx, strings.NewReader(contents2), sourceInfo("stream.bin", contents2, nil))
	require.NoError(t, err)
	assert.Equal(t, int64(len(contents2)), obj.Size())
	assert.Equal(t, contents2, mustRead(obj, t))
	assert.Equal(t, []string{"stream.bin"}, s.names(rootID))
	assert.Equal(t, []string{`{"fileIds":["file1"]}`}, bodiesOf(s.callsTo("/cloud/recyclebin/batchTrash")))

	// With the hash of the content given by the source and a reader
	// which can't be rewound, nothing is spooled
	creates := len(s.callsTo("/cloud/file/create"))
	obj, err = f.Put(ctx, io.NopCloser(strings.NewReader(contents2)), sourceInfo("stream.bin", contents2, map[hash.Type]string{hash.SHA256: sha256Of(contents2)}))
	require.NoError(t, err)
	assert.Equal(t, contents2, mustRead(obj, t))
	assert.Equal(t, creates+1, len(s.callsTo("/cloud/file/create")))
}

// bodiesOf returns the bodies of requests as text
func bodiesOf(calls []recordedCall) []string {
	var bodies []string
	for _, call := range calls {
		bodies = append(bodies, string(call.body))
	}
	return bodies
}

// TestUploadListingLag checks an upload still succeeds when the
// listing takes a moment to show the new file
func TestUploadListingLag(t *testing.T) {
	contents := "lagging"

	t.Run("the listing catches up", func(t *testing.T) {
		s := newFakeService(t)
		f, _ := s.newFs(t, nil)
		ctx := testContext(t)
		// The look at the folder before the upload, and the first look
		// at the new file, don't see it yet
		s.listingLag = 2
		start := time.Now()
		obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("lag.bin", contents, nil))
		require.NoError(t, err)
		assert.Equal(t, "file1", objectID(obj))
		assert.Equal(t, int64(len(contents)), obj.Size())
		wantTime, err := time.Parse(time.RFC3339, "2024-05-06T07:08:09.123+08:00")
		require.NoError(t, err)
		assert.Equal(t, wantTime, obj.ModTime(ctx), "the time comes from the listing")
		assert.GreaterOrEqual(t, time.Since(start), writeLagDelay)
		assert.Len(t, s.callsTo("/cloud/file/list"), 3)
	})

	t.Run("the file never shows up", func(t *testing.T) {
		s := newFakeService(t)
		f, _ := s.newFs(t, nil)
		ctx := testContext(t)
		s.listingLag = 1000
		obj, err := f.Put(ctx, strings.NewReader(contents), sourceInfo("lag.bin", contents, nil))
		require.NoError(t, err)
		// The file is described from what the upload told us
		assert.Equal(t, "file1", objectID(obj))
		assert.Equal(t, int64(len(contents)), obj.Size())
		assert.WithinDuration(t, time.Now(), obj.ModTime(ctx), time.Minute)
		sum, err := obj.Hash(ctx, hash.SHA256)
		require.NoError(t, err)
		assert.Equal(t, sha256Of(contents), sum)
		// One look before the upload, then three more
		assert.Len(t, s.callsTo("/cloud/file/list"), 4)
	})
}

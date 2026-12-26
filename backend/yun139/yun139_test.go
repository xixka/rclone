package yun139

import (
	"reflect"
	"sort"
	"testing"

	"github.com/rclone/rclone/fs"
	"github.com/rclone/rclone/fs/hash"
	"github.com/rclone/rclone/fstest/fstests"
	"github.com/stretchr/testify/assert"
)

// TestIntegration runs integration tests against the remote
//
// It is skipped unless a remote called TestYun139 is configured.
func TestIntegration(t *testing.T) {
	fstests.Run(t, &fstests.Opt{
		RemoteName: "TestYun139:",
		NilObject:  (*Object)(nil),
		ChunkedUpload: fstests.ChunkedUploadConfig{
			MinChunkSize:  minUploadChunkSize,
			MaxChunkSize:  maxUploadChunkSize,
			CeilChunkSize: fstests.NextPowerOfTwo,
		},
	})
}

// SetUploadChunkSize changes the configured upload chunk size, returning the old value.
//
// It is only called by the integration tests while no transfer is in progress.
func (f *Fs) SetUploadChunkSize(cs fs.SizeSuffix) (fs.SizeSuffix, error) {
	if err := checkUploadChunkSize(cs); err != nil {
		return 0, err
	}
	old := f.opt.UploadChunkSize
	f.opt.UploadChunkSize = cs
	return old, nil
}

var (
	_ fstests.SetUploadChunkSizer = (*Fs)(nil)
	_ fs.DirCacheFlusher          = (*Fs)(nil)
)

// TestFeatures checks which optional features the backend advertises:
// everything it has is listed here, so that adding one is a decision
func TestFeatures(t *testing.T) {
	f := &Fs{opt: &Options{}}
	f.features = (&fs.Features{
		CaseInsensitive:         false,
		DuplicateFiles:          false,
		ReadMimeType:            false,
		WriteMimeType:           false,
		CanHaveEmptyDirectories: true,
	}).Fill(testContext(t), f)

	var have []string
	value := reflect.ValueOf(*f.features)
	typ := value.Type()
	for i := 0; i < typ.NumField(); i++ {
		field := value.Field(i)
		switch field.Kind() {
		case reflect.Bool:
			if field.Bool() {
				have = append(have, typ.Field(i).Name)
			}
		case reflect.Func:
			if !field.IsNil() {
				have = append(have, typ.Field(i).Name)
			}
		}
	}
	sort.Strings(have)
	assert.Equal(t, []string{
		"About", "CanHaveEmptyDirectories", "Copy", "DirCacheFlush", "DirMove", "Move",
		"OpenChunkWriter", "Purge", "PutStream", "PutUnchecked",
	}, have)
	assert.Equal(t, hash.Set(hash.SHA256), f.Hashes())
	assert.Equal(t, fs.ModTimeNotSupported, f.Precision())
}

// TestPrecision makes sure the times can't be set, as advertised
func TestPrecision(t *testing.T) {
	f := &Fs{}
	if f.Precision() != fs.ModTimeNotSupported {
		t.Errorf("expected precision %v, got %v", fs.ModTimeNotSupported, f.Precision())
	}
	o := &Object{}
	if err := o.SetModTime(nil, fstestTime()); err != fs.ErrorCantSetModTime {
		t.Errorf("expected %v from SetModTime, got %v", fs.ErrorCantSetModTime, err)
	}
}

// TestNewFsOptions checks the options are validated before anything is contacted
func TestNewFsOptions(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    map[string]string
	}{
		{"client_type", map[string]string{"client_type": "phone"}},
		{"upload_concurrency", map[string]string{"upload_concurrency": "-1"}},
		{"upload_chunk_size", map[string]string{"upload_chunk_size": "1k"}},
		{"mail_cookies", map[string]string{"mail_cookies": "=value; =other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := configmapSimple(tc.m)
			m["type"] = "yun139"
			_, err := NewFs(testContext(t), "test", "", m)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

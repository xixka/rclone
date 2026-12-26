package api_test

import (
	"encoding/json"
	"encoding/xml"
	"testing"
	"time"

	"github.com/rclone/rclone/backend/cloud189/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlexStringUnmarshal(t *testing.T) {
	type payload struct {
		ID api.FlexString `json:"id" xml:"id"`
	}

	t.Run("json_number", func(t *testing.T) {
		var p payload
		require.NoError(t, json.Unmarshal([]byte(`{"id": 1234567890}`), &p))
		assert.Equal(t, api.FlexString("1234567890"), p.ID)
	})

	t.Run("json_string", func(t *testing.T) {
		var p payload
		require.NoError(t, json.Unmarshal([]byte(`{"id": "abc-123"}`), &p))
		assert.Equal(t, api.FlexString("abc-123"), p.ID)
	})

	t.Run("json_null", func(t *testing.T) {
		var p payload
		require.NoError(t, json.Unmarshal([]byte(`{"id": null}`), &p))
		assert.Equal(t, api.FlexString(""), p.ID)
	})

	t.Run("xml_chardata", func(t *testing.T) {
		var p payload
		require.NoError(t, xml.Unmarshal([]byte(`<root><id>98765</id></root>`), &p))
		assert.Equal(t, api.FlexString("98765"), p.ID)
	})
}

func TestTimeUnmarshal(t *testing.T) {
	type payload struct {
		TS api.Time `json:"ts" xml:"ts"`
	}

	cst := time.FixedZone("CST", 8*3600)

	cases := []struct {
		name     string
		raw      string
		wantUTC  time.Time
		wantCST  bool
		wantZero bool
	}{
		{
			name:    "sql_datetime_cst",
			raw:     `"2025-03-14 15:09:26"`,
			wantUTC: time.Date(2025, 3, 14, 7, 9, 26, 0, time.UTC),
			wantCST: true,
		},
		{
			name:    "us_time_with_nbsp",
			raw:     `"Aug 11, 2026, 10:37:18\u202fPM"`,
			wantUTC: time.Date(2026, 8, 11, 14, 37, 18, 0, time.UTC),
			wantCST: true,
		},
		{
			name:    "us_time_with_tz",
			raw:     `"Jan 2, 2006 3:04:05 PM +08"`,
			wantUTC: time.Date(2006, 1, 2, 7, 4, 5, 0, time.UTC),
			wantCST: true,
		},
		{
			name:    "rfc3339",
			raw:     `"2024-06-01T12:30:00Z"`,
			wantUTC: time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC),
			wantCST: false,
		},
		{
			name:     "empty",
			raw:      `""`,
			wantZero: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var p payload
			require.NoError(t, json.Unmarshal([]byte(`{"ts":`+tc.raw+`}`), &p))
			if tc.wantZero {
				assert.True(t, p.TS.IsZero())
			} else {
				if tc.wantCST {
					assert.Equal(t, cst, p.TS.Time().Location())
				}
				assert.True(t, tc.wantUTC.Equal(p.TS.Time().UTC()), "got %v want %v", p.TS.Time().UTC(), tc.wantUTC)
			}
		})
	}

	t.Run("xml_time", func(t *testing.T) {
		var p payload
		require.NoError(t, xml.Unmarshal([]byte(`<root><ts>2025-05-01 08:00:00</ts></root>`), &p))
		assert.True(t, time.Date(2025, 5, 1, 0, 0, 0, 0, time.UTC).Equal(p.TS.Time().UTC()))
	})
}

func TestErrorFormats(t *testing.T) {
	t.Run("int_res_code_zero_is_ok", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"res_code":0,"res_message":"成功"}`))
		assert.Nil(t, e)
	})

	t.Run("string_res_code_zero_is_ok", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"res_code":"0","res_message":"ok"}`))
		assert.Nil(t, e)
	})

	t.Run("string_res_code_error", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"res_code":"FileAlreadyExists","res_message":"file exists"}`))
		require.NotNil(t, e)
		assert.True(t, e.IsCode("FileAlreadyExists"))
		assert.Contains(t, e.Error(), "FileAlreadyExists")
		assert.Contains(t, e.Error(), "file exists")
	})

	t.Run("code_and_msg_error", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"code":"InvalidSessionKey","msg":"session invalid"}`))
		require.NotNil(t, e)
		assert.True(t, e.IsCode("InvalidSessionKey"))
		assert.Contains(t, e.Error(), "session invalid")
	})

	t.Run("numeric_code_error", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"code":-1,"msg":"bad request"}`))
		require.NotNil(t, e)
		assert.Contains(t, e.Error(), "-1")
		assert.Contains(t, e.Error(), "bad request")
	})

	t.Run("errorCode_error", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"errorCode":"UserInvalidOpenToken","errorMsg":"token invalid"}`))
		require.NotNil(t, e)
		assert.True(t, e.IsCode("UserInvalidOpenToken"))
		assert.Contains(t, e.Error(), "token invalid")
	})

	t.Run("error_field", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"error":"AccessDenied","message":"denied"}`))
		require.NotNil(t, e)
		assert.True(t, e.IsCode("AccessDenied"))
		assert.Contains(t, e.Error(), "denied")
	})

	t.Run("xml_error", func(t *testing.T) {
		e := api.ParseErrorResponse(403, []byte(`<error><code>InputStreamReadError</code><message>stream broken</message></error>`))
		require.NotNil(t, e)
		assert.True(t, e.IsCode("InputStreamReadError"))
		assert.Contains(t, e.Error(), "stream broken")
	})

	t.Run("code_success_is_not_error", func(t *testing.T) {
		e := api.ParseErrorResponse(200, []byte(`{"code":"SUCCESS","data":{}}`))
		assert.Nil(t, e)
	})
}

func TestUnescapeName(t *testing.T) {
	assert.Equal(t, "it's a file.txt", api.UnescapeName(`it\'s a file.txt`))
	assert.Equal(t, "plain.txt", api.UnescapeName("plain.txt"))
}

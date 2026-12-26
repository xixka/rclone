---
title: "Cloud189"
description: "Rclone docs for China Telecom Cloud189"
versionIntroduced: "v1.77"
---

# Cloud189

This is a backend for China Telecom's [Cloud189](https://cloud.189.cn/) (天翼云盘)
personal and family cloud storage service using the web/PC protocol.

Paths are specified as `remote:path`

Paths may be as deep as required, e.g. `remote:directory/subdirectory`.

## Configuration

The initial setup for Cloud189 authenticates with your China Telecom account
username (phone number, username, or email) and password.

Here is an example of how to make a remote called `remote`. First run:

```console
rclone config
```

This will guide you through an interactive setup process:

```text
No remotes found, make a new one?
n) New remote
s) Set configuration password
q) Quit config
n/s/q> n
name> remote
Type of storage to configure.
Choose a number from below, or type in your own value
[snip]
XX / Cloud189 (China Telecom 天翼云盘)
   \ (cloud189)
[snip]
Storage> cloud189
China Telecom account username, phone number, or email.
user> 13800138000
China Telecom account password.
y) Yes, type in my own password
g) Generate random password
y/g> y
Enter the password:
password:
Confirm the password:
password:
Edit advanced config?
y) Yes
n) No
y/n> n
Remote config
Image captcha verification is required.

The captcha image has been saved to:
  /tmp/rclone-cloud189-captcha-123456.png

Open this image file and enter the verification code (the temporary file will be deleted automatically).
config_vcode> ABCD
Second-device SMS verification is required.

A verification code has been sent to 138****8000.
Enter the SMS code to finish logging in.
config_sms_code> 654321
Configuration complete.
Options:
- type: cloud189
- user: 13800138000
- pass: *** ENCRYPTED ***
- access_token: XXX
- refresh_token: XXX
- device_id: XXX
- user_finger: 1234567890
Keep this "remote" remote?
y) Yes this is OK
e) Edit this remote
d) Delete this remote
y/e/d> y
```

Once configured you can use `rclone` like this (replace `remote` with the name
you gave your remote):

List directories in top level of your Cloud189 drive

```console
rclone lsd remote:
```

List all the files in your Cloud189 drive

```console
rclone ls remote:
```

Copy a local directory to a Cloud189 directory called `backup`

```console
rclone copy /home/source remote:backup
```

Display storage quota and usage

```console
rclone about remote:
```

### Interactive login challenges (Captcha and SMS)

Cloud189's login service (`open.e.189.cn`) may require two interactive steps
that cannot be completed purely headlessly:

1. **Image captcha**: When triggered, `rclone config` downloads the captcha
   PNG image to a temporary file, prints its path, and prompts for the
   characters shown. The temporary file is removed automatically afterward.
   In non-interactive runs, rclone returns an explicit error instructing you
   to run `rclone config` (or supply `vcode` / OAuth tokens directly).
2. **Second-device SMS verification**: On new devices or sessions, Cloud189
   requires a one-time SMS code sent to your registered mobile phone.
   `rclone config` triggers the SMS, displays the masked mobile number, prompts
   for the code, and persists the resulting `DEVICEID` cookie into `device_id`
   in `rclone.conf` so subsequent logins skip SMS verification.

Rclone does not integrate with external OCR services or QR-code login. If you
prefer passwordless setup or already hold tokens from the official client, you
can configure `access_token` and/or `refresh_token` directly in the advanced
options and leave `user` and `pass` blank.

### Personal Cloud and Family Cloud

By default `cloud_type` is set to `personal` (个人云). To access a China Telecom
Family Cloud drive (家庭云), set `cloud_type = family` in the advanced options.
If `family_id` is left blank, rclone queries the family list endpoint and
selects the default family group automatically; you can also set `family_id`
explicitly to target a specific group.

### Modification times and hashes

Cloud189 does not support setting modification times; timestamps are always
assigned by the server on upload and are read-only (`ModTimeNotSupported`).

Cloud189 provides MD5 hashes for files. When `rapid_upload` is enabled (the
default), rclone attempts server-side rapid upload (秒传) before streaming file
data. Rapid upload requires the source MD5 hash: rclone's copy/move pipeline
usually computes this anyway for post-transfer verification (or uses a cached
hash), though sources without a pre-computed MD5 may be read to compute it. If
the file is not already present on Cloud189 (a rapid upload miss), no extra data
is sent on the wire and rclone falls back to a normal chunked upload. Set
`rapid_upload = false` to skip rapid upload checks entirely.

### Chunked uploads and streaming

Uploads use Cloud189's multipart stream API driven by rclone's pooled chunk
uploader (`upload_chunk_size`, default 10 MiB; `upload_concurrency`, default 3).
For very large files, rclone automatically scales the slice size up to match
Cloud189's part-count limits (999 parts for 10 MiB and 20 MiB slices, and 1999
parts for 50 MiB-and-larger slices).

Cloud189 expects its standard slice size based on file size (10 MiB, 20 MiB,
then multiples of 10 MiB starting at 50 MiB). Non-default `upload_chunk_size`
values are unverified against the live service, so leaving `upload_chunk_size`
at its default of 10 MiB is recommended.

For direct `OpenChunkWriter` callers (such as multi-thread copies of files
larger than `upload_chunk_size`), rclone performs one extra full read of the
source before initializing the upload in order to compute the required whole-file
and per-slice MD5 digests up front.

For unknown-size streams (such as `rclone rcat`), rclone spools the input to a
temporary file first because Cloud189's upload initialization endpoint requires
the exact file size up front.

### Restricted filename characters

Cloud189 escapes single quotes (`'`) as `\'` in file and directory listings;
rclone unescapes these automatically. In addition to the
[default restricted characters set](/overview/#restricted-characters), the
default encoding replaces backslashes (`\`), invalid UTF-8 sequences, control
characters, and `.` / `..` names.

<!-- autogenerated options start - DO NOT EDIT - instead edit fs.RegInfo in backend/cloud189/cloud189.go and run make backenddocs to verify --> <!-- markdownlint-disable-line line-length -->
### Standard options

Here are the Standard options specific to cloud189 (Cloud189 (China Telecom 天翼云盘)).

#### --cloud189-user

China Telecom account username, phone number, or email.

Not required when access_token or refresh_token is provided directly.

Properties:

- Config:      user
- Env Var:     RCLONE_CLOUD189_USER
- Type:        string
- Required:    false

#### --cloud189-pass

China Telecom account password.

Not required when access_token or refresh_token is provided directly.

**NB** Input to this must be obscured - see [rclone obscure](/commands/rclone_obscure/).

Properties:

- Config:      pass
- Env Var:     RCLONE_CLOUD189_PASS
- Type:        string
- Required:    false

### Advanced options

Here are the Advanced options specific to cloud189 (Cloud189 (China Telecom 天翼云盘)).

#### --cloud189-cloud-type

Type of Cloud189 drive to access.

Choose "personal" for personal cloud drive or "family" for family cloud drive.

Properties:

- Config:      cloud_type
- Env Var:     RCLONE_CLOUD189_CLOUD_TYPE
- Type:        string
- Default:     "personal"
- Examples:
  - "personal"
    - Personal Cloud Drive (个人云)
  - "family"
    - Family Cloud Drive (家庭云)

#### --cloud189-family-id

Family cloud ID when cloud_type is set to "family".

Leave blank normally to auto-detect the default family group.

Properties:

- Config:      family_id
- Env Var:     RCLONE_CLOUD189_FAMILY_ID
- Type:        string
- Required:    false

#### --cloud189-root-folder-id

ID of the root folder.

Leave blank to use the default root ("-11" for personal cloud, "" for family cloud).

Properties:

- Config:      root_folder_id
- Env Var:     RCLONE_CLOUD189_ROOT_FOLDER_ID
- Type:        string
- Required:    false

#### --cloud189-access-token

OAuth access token for Cloud189.

Saved and refreshed automatically by rclone, or may be supplied directly instead of user/pass.

Properties:

- Config:      access_token
- Env Var:     RCLONE_CLOUD189_ACCESS_TOKEN
- Type:        string
- Required:    false

#### --cloud189-refresh-token

OAuth refresh token for Cloud189.

Saved and refreshed automatically by rclone, or may be supplied directly instead of user/pass.
Clear this field when switching accounts.

Properties:

- Config:      refresh_token
- Env Var:     RCLONE_CLOUD189_REFRESH_TOKEN
- Type:        string
- Required:    false

#### --cloud189-rapid-upload

Attempt rapid upload (秒传) using the source MD5 hash before uploading file data.

Cloud189 requires the source MD5 hash to check whether the file already exists on the server.
Rclone's copy/move pipeline normally computes the source MD5 for verification anyway, though
sources without a pre-computed hash (such as direct local reads or VFS writes) may be read
once to calculate it. A miss incurs no extra upload traffic and falls back to a normal chunked
upload. Set to false to skip rapid upload checks.

Properties:

- Config:      rapid_upload
- Env Var:     RCLONE_CLOUD189_RAPID_UPLOAD
- Type:        bool
- Default:     true

#### --cloud189-upload-chunk-size

Chunk size for multipart stream uploads.

Must be between 100 KiB and 100 MiB (default 10 MiB).
Cloud189 expects its standard slice size based on file size (10 MiB, 20 MiB, then multiples
of 10 MiB from 50 MiB), so leaving this at the default is recommended; non-default values are
unverified against the live service. For very large files, rclone automatically increases the
slice size to stay within Cloud189's part-count limits.

Properties:

- Config:      upload_chunk_size
- Env Var:     RCLONE_CLOUD189_UPLOAD_CHUNK_SIZE
- Type:        SizeSuffix
- Default:     10Mi

#### --cloud189-upload-concurrency

Concurrency for chunked uploads (1-32).

Number of chunks of the same file uploaded in parallel.

Properties:

- Config:      upload_concurrency
- Env Var:     RCLONE_CLOUD189_UPLOAD_CONCURRENCY
- Type:        int
- Default:     3

#### --cloud189-hard-delete

Permanently delete objects from the recycle bin after removal.

When false (the default), deleted files and folders are moved to the recycle bin.

Properties:

- Config:      hard_delete
- Env Var:     RCLONE_CLOUD189_HARD_DELETE
- Type:        bool
- Default:     false

#### --cloud189-list-chunk

Number of entries to request per directory listing page (1-1000).

Properties:

- Config:      list_chunk
- Env Var:     RCLONE_CLOUD189_LIST_CHUNK
- Type:        int
- Default:     1000

#### --cloud189-device-id

DEVICEID cookie issued after second-device SMS verification.

Saved automatically by rclone so subsequent logins avoid repeating SMS verification.

Properties:

- Config:      device_id
- Env Var:     RCLONE_CLOUD189_DEVICE_ID
- Type:        string
- Required:    false

#### --cloud189-user-finger

Device fingerprint sent with login requests.

Generated and saved automatically when left blank.

Properties:

- Config:      user_finger
- Env Var:     RCLONE_CLOUD189_USER_FINGER
- Type:        string
- Required:    false

#### --cloud189-client-sn

Optional device serial number captured from the official Cloud189 PC client.

Leave blank if you do not have one.

Properties:

- Config:      client_sn
- Env Var:     RCLONE_CLOUD189_CLIENT_SN
- Type:        string
- Required:    false

#### --cloud189-jg-open-id

Optional push identifier reported by the official Cloud189 PC client.

Properties:

- Config:      jg_open_id
- Env Var:     RCLONE_CLOUD189_JG_OPEN_ID
- Type:        string
- Required:    false

#### --cloud189-vcode

Image captcha verification code for non-interactive password login.

Normally not needed; run "rclone config" to complete captcha prompts interactively.

Properties:

- Config:      vcode
- Env Var:     RCLONE_CLOUD189_VCODE
- Type:        string
- Required:    false

#### --cloud189-sms-code

SMS verification code for non-interactive second-device authentication.

Normally not needed; run "rclone config" to complete SMS verification interactively.

Properties:

- Config:      sms_code
- Env Var:     RCLONE_CLOUD189_SMS_CODE
- Type:        string
- Required:    false

#### --cloud189-encoding

The encoding for the backend.

See the [encoding section in the overview](/overview/#encoding) for more info.

Properties:

- Config:      encoding
- Env Var:     RCLONE_CLOUD189_ENCODING
- Type:        Encoding
- Default:     Slash,BackSlash,Del,Ctl,InvalidUtf8,Dot

#### --cloud189-description

Description of the remote.

Properties:

- Config:      description
- Env Var:     RCLONE_CLOUD189_DESCRIPTION
- Type:        string
- Required:    false

<!-- autogenerated options stop -->

## Limitations

- **No modification time preservation**: Server-side timestamps cannot be set
  via the API; `SetModTime` returns `ErrorCantSetModTime`.
- **Interactive login challenges**: Image captcha and second-device SMS
  verification require interactive input via `rclone config` (or pre-supplied
  `vcode` / `sms_code` / `device_id` / OAuth tokens). External OCR services and
  QR-code login are not supported.
- **Unknown-size uploads**: Streams with unknown size (`-1`) are spooled to a
  temporary file before initiating multipart upload because Cloud189 requires
  the total file size up front.
- **Batch task polling**: Server-side `Copy`, `Move`, `DirMove`, and `Remove`
  operations execute asynchronously via Cloud189 batch tasks; very high
  concurrency may be throttled by Cloud189's API rate limits.
- **Deletion behavior**: By default deletions move items to the recycle bin;
  set `hard_delete = true` to also clear deleted items from the recycle bin.

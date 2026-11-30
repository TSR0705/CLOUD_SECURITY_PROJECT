# Developer quick start

From zero to a scanned, stored file. The commands are the same calls the live smoke test made
(`infrastructure/deploy/smoke-test.sh`); placeholders are in angle brackets.

## 1. Get an API key

1. Sign up in the developer console (`/console/signup` on your deployment, or `http://localhost:3000/console/signup`
   locally). This creates your account and organisation.
2. Create a project and choose a policy preset (`documents` allows PDF, text, CSV and Office files).
3. Create an API key with scopes `upload` and `read`. It is shown **once**; store it in your secret
   manager, not in source code.

```bash
export SUG_URL="<https://your-deployment>"    # e.g. http://127.0.0.1:3001 locally
export SUG_KEY="<sug_xxxxxxxx_...>"            # never commit this
curl -s "$SUG_URL/api/v1/auth/probe" -H "authorization: Bearer $SUG_KEY"
```

## 2. Open an upload session

```bash
FILE=report.pdf
SIZE=$(wc -c < "$FILE")
curl -s -X POST "$SUG_URL/api/v1/upload/session" \
  -H "authorization: Bearer $SUG_KEY" -H 'content-type: application/json' \
  -d "{\"filename\":\"$FILE\",\"declaredMime\":\"application/pdf\",\"declaredSize\":$SIZE}" > session.json
SID=$(jq -r .sessionId session.json); TOKEN=$(jq -r .uploadToken session.json)
```

A `400` here means the policy refused the name, type or size before any bytes were sent.

## 3. Upload the bytes

```bash
curl -s -X PUT "$SUG_URL/api/v1/upload/$SID" \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/pdf' \
  --data-binary @"$FILE"
```

The response (`202`) has `fileId` and the server-computed `sha256`. The file is now in quarantine.

## 4. Wait for the decision

```bash
while :; do
  s=$(curl -s "$SUG_URL/api/v1/upload/$SID/status" -H "authorization: Bearer $SUG_KEY" | jq -r .fileStatus)
  case "$s" in PROMOTED|BLOCKED|IN_REVIEW|ERROR|DELETED) break ;; esac
  sleep 3
done
echo "$s"
```

`PROMOTED` means allowed and stored encrypted. `BLOCKED`, `IN_REVIEW` and `ERROR` mean your
application must not use the file (an operator can later resolve `IN_REVIEW`). The developer console shows the findings for each file.

## 5. Download

```bash
FILE_ID=$(curl -s "$SUG_URL/api/v1/upload/$SID/status" -H "authorization: Bearer $SUG_KEY" | jq -r .fileId)
curl -s -o downloaded.pdf "$SUG_URL/api/v1/files/$FILE_ID" -H "authorization: Bearer $SUG_KEY"
```

## Test files

Use harmless samples only. The [EICAR test string](https://www.eicar.org/download-anti-malware-testfile/)
must be BLOCKED; a text file renamed to `.pdf` should go to IN_REVIEW with `MAGIC_EXTENSION_MISMATCH`.
Never upload real malware to a shared deployment.

## Next

- Full route list and error codes: [API_REFERENCE.md](API_REFERENCE.md)
- TypeScript client: [SDK_INTEGRATION.md](SDK_INTEGRATION.md)

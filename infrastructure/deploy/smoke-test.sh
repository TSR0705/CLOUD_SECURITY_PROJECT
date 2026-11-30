#!/bin/bash
# SUG live smoke test: acts as a new customer through the public Vercel site.
# Usage (on the VM, needs curl, jq, openssl, python3): sudo bash smoke-test.sh [base-url]
# Passwords are random, generated here, and never printed.
set -u
B="${1:-https://sug-dashboard.vercel.app}"
W=$(mktemp -d); cd "$W"
R=$(openssl rand -hex 3)
pw() { echo "Sg$(openssl rand -hex 10)Qa9"; }
js() { jq -c "$@" 2>/dev/null; }
register() { # name org email -> prints token org
  curl -s -X POST $B/api/v1/console/register -H 'content-type: application/json' \
    -d "$(jq -n --arg e "$3" --arg p "$(pw)" --arg n "$1" --arg o "$2" '{email:$e,password:$p,displayName:$n,organizationName:$o}')"
}
r1=$(register "Priya Sharma" "Sharma Health Clinic (smoke test $R)" "priya.sharma.$R@example.com")
TOK=$(echo "$r1" | jq -r '.accessToken // empty'); ORG=$(echo "$r1" | jq -r '.organizationId // empty')
echo "1 register via Vercel: $([ -n "$TOK" ] && echo OK || echo "FAIL $(echo "$r1"|js '{status,detail}')")"
A="authorization: Bearer $TOK"
me=$(curl -s $B/api/v1/console/me -H "$A"); echo "2 console/me: $(echo "$me" | js '{name:(.user.displayName // .displayName), orgs:((.organizations // .memberships // [])|length)}')"
p=$(curl -s -X POST $B/api/v1/console/organizations/$ORG/projects -H "$A" -H 'content-type: application/json' -d '{"name":"Patient Documents","preset":"documents"}')
PID=$(echo "$p" | jq -r '.id // empty'); echo "3 project: $([ -n "$PID" ] && echo OK || echo "FAIL $(echo "$p"|js .)")"
k=$(curl -s -D kh -X POST $B/api/v1/console/projects/$PID/keys -H "$A" -H 'content-type: application/json' -d '{"scopes":["upload","read"]}')
KEY=$(echo "$k" | jq -r '.apiKey // empty')
echo "4 api key: $(echo "$KEY" | grep -qE '^sug_[0-9a-f]{8}_[0-9a-f]{64}$' && echo OK || echo FAIL) cache-control=$(grep -i '^cache-control' kh | tr -d '\r' | cut -d' ' -f2-)"
K="authorization: Bearer $KEY"

python3 - <<'PY'
objs=[b"<</Type/Catalog/Pages 2 0 R>>",b"<</Type/Pages/Kids[3 0 R]/Count 1>>",
      b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 300 200]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
      None,b"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"]
s=b"BT /F1 18 Tf 30 100 Td (Lab report - smoke test) Tj ET"
objs[3]=b"<</Length %d>>\nstream\n"%len(s)+s+b"\nendstream"
out=b"%PDF-1.4\n"; offs=[]
for i,o in enumerate(objs,1):
    offs.append(len(out)); out+=b"%d 0 obj\n"%i+o+b"\nendobj\n"
x=len(out); out+=b"xref\n0 %d\n0000000000 65535 f \n"%(len(objs)+1)+b"".join(b"%010d 00000 n \n"%o for o in offs)
out+=b"trailer\n<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF\n"%(len(objs)+1,x)
open("report.pdf","wb").write(out)
PY
# EICAR test string, split so this script itself is not flagged by antivirus software.
printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-' 'STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > eicar.txt
printf 'This is plain text pretending to be a PDF.\n' > invoice.pdf
printf 'MZ\x90\x00 fake executable' > setup.exe

up() { # label filename mime file
  s=$(curl -s -X POST $B/api/v1/upload/session -H "$K" -H 'content-type: application/json' \
      -d "$(jq -n --arg f "$2" --arg m "$3" --argjson n "$(stat -c%s "$4")" '{filename:$f,declaredMime:$m,declaredSize:$n}')")
  sid=$(echo "$s" | jq -r '.sessionId // empty'); ut=$(echo "$s" | jq -r '.uploadToken // empty')
  if [ -z "$sid" ]; then echo "$1: session refused -> $(echo "$s" | js '{status,detail}')"; return; fi
  u=$(curl -s -X PUT $B/api/v1/upload/$sid -H "authorization: Bearer $ut" -H "content-type: $3" --data-binary @"$4")
  FID=$(echo "$u" | jq -r '.fileId // empty')
  [ -n "$FID" ] || { echo "$1: upload failed -> $(echo "$u" | js '{status,detail}')"; return; }
  for i in $(seq 1 36); do
    f=$(curl -s $B/api/v1/console/files/$FID -H "$A"); st=$(echo "$f" | jq -r '.status // empty')
    case "$st" in PROMOTED|BLOCKED|IN_REVIEW|REJECTED|FAILED|DELETED) break;; esac; sleep 5
  done
  echo "$1: $st after ~$((i*5))s; decision=$(echo "$f" | js '.decision|{result,reason}'); findings=$(echo "$f" | jq -r '[.findings[]?|select(.outcome!="PASS")|"\(.engine):\(.reason)"]|join(",")'); stored=$(echo "$f" | jq -r '[.storage[]?|"\(.zone)/\(.encryption)"]|join(",")')"
  LAST=$FID; LASTST=$st
}
echo "5 uploads (through Vercel -> Azure):"
up "  clean PDF " report.pdf application/pdf report.pdf;  CLEAN=$LAST
if [ "$LASTST" = PROMOTED ]; then
  curl -s -D dh -o dl.bin $B/api/v1/files/$CLEAN -H "$K"
  echo "    download: http=$(head -1 dh | cut -d' ' -f2) identical=$([ "$(sha256sum < dl.bin)" = "$(sha256sum < report.pdf)" ] && echo YES || echo NO) disposition=$(grep -i '^content-disposition' dh | tr -d '\r' | cut -d' ' -f2 | cut -c1-30) nosniff=$(grep -qi 'x-content-type-options: nosniff' dh && echo yes || echo no)"
fi
up "  EICAR txt " eicar.txt text/plain eicar.txt; EIC=$LAST
[ -n "${EIC:-}" ] && echo "    download blocked file: http=$(curl -s -o /dev/null -w '%{http_code}' $B/api/v1/files/$EIC -H "$K")"
up "  fake PDF  " invoice.pdf application/pdf invoice.pdf
up "  .exe      " setup.exe application/octet-stream setup.exe

r2=$(register "Arjun Mehta" "Mehta Logistics (smoke test $R)" "arjun.mehta.$R@example.com"); T2=$(echo "$r2" | jq -r '.accessToken // empty')
echo "6 tenant isolation: other org reads Priya's file -> $(curl -s -o /dev/null -w '%{http_code}' $B/api/v1/console/files/$CLEAN -H "authorization: Bearer $T2"), other org reads her project -> $(curl -s -o /dev/null -w '%{http_code}' $B/api/v1/console/projects/$PID -H "authorization: Bearer $T2")"
echo "7 usage: $(curl -s $B/api/v1/console/organizations/$ORG/usage -H "$A" | js '{uploads:(.uploadsThisMonth.used // .uploads.used // .uploadsThisMonth), files:(.filesByStatus // null)}' | cut -c1-200)"
echo "8 no key: $(curl -s -o /dev/null -w '%{http_code}' -X POST $B/api/v1/upload/session -H 'content-type: application/json' -d '{"filename":"a.pdf","declaredMime":"application/pdf","declaredSize":10}')  bad key: $(curl -s -o /dev/null -w '%{http_code}' -X POST $B/api/v1/upload/session -H 'authorization: Bearer sug_00000000_'$(printf '0%.0s' $(seq 64)) -H 'content-type: application/json' -d '{"filename":"a.pdf","declaredMime":"application/pdf","declaredSize":10}')"
echo "test accounts: priya.sharma.$R@example.com, arjun.mehta.$R@example.com (random passwords, discarded)"
rm -rf "$W"

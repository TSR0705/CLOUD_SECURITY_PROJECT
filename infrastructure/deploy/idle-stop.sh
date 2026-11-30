#!/usr/bin/env bash
# =============================================================================
# Secure Upload Gateway - deallocate this Azure VM when nobody has used the API for a while,
# so a student credit lasts. Run every 15 minutes by sug-idle-stop.timer (see install-idle-stop.sh).
#
# "Used" = at least one request to /api/v1/ in Caddy's access log (health checks and random
# internet scanners hitting other paths do not count). A deallocated VM costs nothing for
# compute; start it again from the Azure portal (Virtual machines > sug-vm > Start) and the
# whole stack comes back by itself (every container has restart: unless-stopped).
#
# Permissions: the VM's system-assigned managed identity holds a custom role that allows only
# reading and deallocating this one VM. No keys or passwords are stored on the machine.
# =============================================================================
set -uo pipefail
IDLE_MIN="${SUG_IDLE_MINUTES:-120}"
log() { logger -t sug-idle-stop "$*"; }

CID="$(docker ps -q --filter name=sug-caddy 2>/dev/null | head -1)"
[ -n "$CID" ] || exit 0                       # stack not running (installing or stopped): do nothing

# Give a freshly started stack a full idle window before judging it.
STARTED="$(docker inspect -f '{{.State.StartedAt}}' "$CID")"
AGE_MIN=$(( ( $(date +%s) - $(date -d "$STARTED" +%s) ) / 60 ))
[ "$AGE_MIN" -ge "$IDLE_MIN" ] || exit 0

HITS="$(docker logs --since "${IDLE_MIN}m" "$CID" 2>&1 | grep -c '"uri":"/api/v1/')"
[ "$HITS" -eq 0 ] || exit 0

MD='http://169.254.169.254/metadata'
TOKEN="$(curl -fsS -H Metadata:true "$MD/identity/oauth2/token?api-version=2018-02-01&resource=https://management.azure.com/" | jq -r .access_token)" \
  || { log "no managed-identity token; not stopping"; exit 0; }
RID="$(curl -fsS -H Metadata:true "$MD/instance/compute/resourceId?api-version=2021-02-01&format=text")" \
  || { log "no resource id; not stopping"; exit 0; }
log "no /api/v1 requests for ${IDLE_MIN} min - deallocating ${RID##*/}"
curl -fsS -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Length: 0' \
  "https://management.azure.com${RID}/deallocate?api-version=2024-07-01" >/dev/null \
  || log "deallocate request failed"

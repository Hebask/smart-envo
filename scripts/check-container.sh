#!/usr/bin/env bash
set -euo pipefail

image=$1
ADMIN_API_KEY=$(python3 -c 'import secrets; print(secrets.token_hex(32))')
export ADMIN_API_KEY
container=$(docker run --detach --cap-drop ALL --security-opt no-new-privileges \
  --publish 127.0.0.1::5000 --env ADMIN_API_KEY "$image")
trap 'docker rm -fv "$container" >/dev/null' EXIT
endpoint="http://$(docker port "$container" 5000/tcp)"

for attempt in {1..20}; do
  if curl --fail --silent --max-time 2 "$endpoint/api/ready" >/dev/null; then
    python3 - "$endpoint" <<'PY'
import os
import sys
from urllib.request import Request, urlopen

base = sys.argv[1]
with urlopen(base + "/api/health", timeout=3) as response:
    assert response.status == 200
request = Request(base + "/api/me", headers={"X-API-Key": os.environ["ADMIN_API_KEY"]})
with urlopen(request, timeout=3) as response:
    assert response.status == 200
print("The software API initialized SQLite and answered authenticated requests.")
PY
    exit 0
  fi
  sleep 1
done
docker logs "$container" >&2
exit 1

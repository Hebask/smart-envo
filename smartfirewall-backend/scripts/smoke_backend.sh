#!/usr/bin/env bash
set +x
set -euo pipefail

base_url="${BASE_URL:-http://127.0.0.1:5000}"
base_url="${base_url%/}"
curl_options=(--fail --silent --show-error --max-time 5 --output /dev/null --proto '=http,https')

curl "${curl_options[@]}" "$base_url/api/health"
curl "${curl_options[@]}" "$base_url/api/ready"
printf '%s\n' 'API health and readiness passed.'

if [[ -n "${ADMIN_API_KEY:-}" ]]; then
    if [[ "$ADMIN_API_KEY" == *$'\n'* || "$ADMIN_API_KEY" == *$'\r'* ]]; then
        printf '%s\n' 'ADMIN_API_KEY must be one line.' >&2
        exit 2
    fi
    printf 'X-API-Key: %s\n' "$ADMIN_API_KEY" |
        curl "${curl_options[@]}" --header @- "$base_url/api/me"
    printf '%s\n' 'Authenticated API check passed.'
fi

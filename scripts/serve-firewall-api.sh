#!/bin/sh
set -eu

export ENABLE_EDGE_OPERATIONS=false
flask --app smartfirewall:create_app init-db
exec gunicorn --bind 0.0.0.0:5000 --workers 2 \
  --access-logfile - \
  --access-logformat '{"event":"http_request","method":"%(m)s","status":%(s)s,"duration_us":%(D)s}' \
  'smartfirewall:create_app()'

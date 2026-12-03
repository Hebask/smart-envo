# Software API

The software demo listens at `http://127.0.0.1:5000`. The [OpenAPI specification](openapi.json) describes its three routes.

| Method | Path | Meaning |
| --- | --- | --- |
| GET | `/api/health` | The Flask process is accepting requests. |
| GET | `/api/ready` | The configured SQLite database is readable and initialized. |
| GET | `/api/me` | The current admin identity when the request is authenticated. |

## Check liveness and readiness

```bash
curl -fsS http://127.0.0.1:5000/api/health
curl -fsS http://127.0.0.1:5000/api/ready
```

The readiness response after database initialization looks like this.

```json
{"ok": true, "database": "ready"}
```

An unavailable database returns HTTP 503 with `{"ok": false, "database": "unavailable"}`. Check the configured database path, file permissions, and schema initialization.

## Read the current identity

Supply the same `ADMIN_API_KEY` that the local API process received. Send the header on stdin so the value stays out of curl's command-line arguments.

```bash
printf 'X-API-Key: %s\n' "$ADMIN_API_KEY" |
    curl -fsS --header @- http://127.0.0.1:5000/api/me
```

A request without a valid identity returns HTTP 401. A dashboard identity with insufficient privileges receives HTTP 403. The trusted dashboard flow sends `X-User-Email` and `X-Frontend-Secret` over the configured private connection. The API verifies the shared secret and looks up the active user in SQLite.

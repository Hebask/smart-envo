# Smart Envo

[![CI](https://github.com/Hebask/smart-envo/actions/workflows/ci.yml/badge.svg)](https://github.com/Hebask/smart-envo/actions/workflows/ci.yml) [![Backend coverage baseline 23%](https://img.shields.io/badge/coverage_baseline-23%25-blue)](https://github.com/Hebask/smart-envo/actions/workflows/ci.yml)

Smart Envo brings firewall policy, device groups, schedules, domain restrictions, and activity history into a Flask API and an optional administration dashboard. The Raspberry Pi project is associated with the IEEE AIS 2026 paper *Toward AI-Governed Smart Educational Networks: A Policy-Based Firewall for User and Device Control*. [Paper](https://doi.org/10.1109/AIS69919.2026.11621804)

## Architecture

```mermaid
flowchart LR
    Admin["Admin client or optional Flask dashboard"] --> API["Flask API"]
    API --> Auth["API key or trusted dashboard identity"]
    API --> DB[("SQLite policy and activity")]
    subgraph Pi["Raspberry Pi edge mode"]
        Scheduler["Policy scheduler"] --> DB
        Observer["DNS observer"] --> DB
        Scheduler --> Host["Linux firewall and DNS services"]
        API --> Host
    end
```

The API starts as a web process. A Docker smoke run uses software mode with a dedicated SQLite database. On the Pi, the policy scheduler and DNS observer run as separate processes with the host access their jobs require. [On-device runbook](docs/edge-runbook.md)

**Stack** · Python 3.12, Flask Blueprints, Pydantic Settings, SQLite, APScheduler, Scapy, Linux firewall tooling, Gunicorn, and Docker Compose.

## Run the software demo

From the repository root, start the API. Compose initializes the demo database and publishes the API on loopback.

```bash
docker compose up --build --detach
curl --retry 5 --retry-all-errors -fsS http://127.0.0.1:5000/api/health
curl -fsS http://127.0.0.1:5000/api/ready
```

The health endpoint reports whether the API process can respond. Readiness checks whether the configured SQLite database has the expected schema.

![Readiness response from the software API backed by SQLite](docs/images/local-readiness.png)

To exercise authenticated access, generate a key in your local shell and restart the demo API with that runtime value.

```bash
export ADMIN_API_KEY
ADMIN_API_KEY="$(python3 -c 'from secrets import token_hex; print(token_hex(32))')"
docker compose up --build --detach --force-recreate
printf 'X-API-Key: %s\n' "$ADMIN_API_KEY" |
    curl --retry 5 --retry-all-errors -fsS --header @- http://127.0.0.1:5000/api/me
docker compose down
unset ADMIN_API_KEY
```

A clean demo database returns the API-key admin identity. A missing or invalid key returns HTTP 401. Keep production credentials in your environment or an owner-readable env file. [API examples](docs/api.md) · [OpenAPI specification](docs/openapi.json)

## Develop the API locally

Install [uv](https://docs.astral.sh/uv/) and Python 3.12. From the repository root:

```bash
uv sync --locked
export DB_PATH="$PWD/.local/smart-envo.sqlite3"
export ENABLE_EDGE_OPERATIONS=false
uv run flask --app smartfirewall:create_app init-db
uv run gunicorn --chdir smartfirewall-backend --bind 127.0.0.1:5000 wsgi:app
```

Inspect `smartfirewall-backend/.env.example` before setting deployment variables. Set `SMART_ENVO_ENV_FILE` to load a specific env file.

The optional Flask dashboard is in `smartfirewall-frontend/`. It requires its own Python environment, a configured backend, and an active admin in SQLite. [Dashboard setup](docs/dashboard.md)

## Limits and roadmap

- Software mode covers HTTP behavior, SQLite setup, and authorization. Firewall rule application, DNS capture, policy timing on device, and rollback require a controlled Raspberry Pi run.
- SQLite stores policy and activity locally. Before wider deployment, document retention, backup cadence, and which operators have access to captured metadata.
- The API uses a static key for automation and a shared secret for the trusted dashboard connection. Keep it behind a private access boundary and terminate TLS before allowing remote administration.
- The next release milestone is an on-device verification record with the Pi model, OS version, interface layout, tested policies, and recovery outcome.

## Development checks

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest --cov
uv build
```

The software suite measured 23% package-wide coverage at the release baseline. On-device paths await Raspberry Pi testing. CI uploads fresh reports for each run.

[Contribution guide](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Apache 2.0 license](LICENSE)

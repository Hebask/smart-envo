from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

import pytest
from flask import Flask

from smartfirewall import create_app, db
from smartfirewall.config import get_openai_config
from smartfirewall.db import get_db

_ADMIN_KEY = "synthetic-admin-key"
_FRONTEND_SECRET = "synthetic-frontend-key"


@pytest.fixture
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Flask:
    monkeypatch.setenv("SMART_ENVO_ENV_FILE", str(tmp_path / "missing.env"))
    return create_app(
        {
            "TESTING": True,
            "DB_PATH": str(tmp_path / "local state #" / "iot.db"),
            "ADMIN_API_KEY": _ADMIN_KEY,
            "FRONTEND_SHARED_SECRET": _FRONTEND_SECRET,
            "TRUST_FRONTEND_EMAIL_AUTH": True,
            "ENABLE_EDGE_OPERATIONS": False,
        }
    )


def _initialize(app: Flask) -> None:
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code == 0, result.output


def test_factory_and_health_dont_create_sqlite(app: Flask) -> None:
    db_path = Path(app.config["DB_PATH"])
    client = app.test_client()

    assert client.get("/api/health").get_json() == {"ok": True}
    response = client.get("/api/ready")
    assert response.status_code == 503
    assert response.get_json() == {"ok": False, "database": "unavailable"}
    assert not db_path.exists()
    assert not db_path.parent.exists()


def test_init_db_is_repeatable_and_makes_configured_storage_ready(app: Flask) -> None:
    _initialize(app)
    _initialize(app)

    assert Path(app.config["DB_PATH"]).is_file()
    response = app.test_client().get("/api/ready")
    assert response.status_code == 200
    assert response.get_json() == {"ok": True, "database": "ready"}


def test_failed_initialization_rolls_back_schema(
    app: Flask, monkeypatch: pytest.MonkeyPatch
) -> None:
    def rejected_migration(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE interrupted (id INTEGER PRIMARY KEY)")
        raise sqlite3.OperationalError("synthetic migration failure")

    monkeypatch.setattr(db, "_initialize_schema", rejected_migration)
    result = app.test_cli_runner().invoke(args=["init-db"])

    assert result.exit_code != 0
    with app.app_context(), closing(get_db()) as conn:
        assert (
            conn.execute("SELECT name FROM sqlite_schema WHERE name = 'interrupted'").fetchone()
            is None
        )


def test_ready_rejects_an_existing_uninitialized_file(app: Flask) -> None:
    db_path = Path(app.config["DB_PATH"])
    db_path.parent.mkdir()
    db_path.touch()

    assert app.test_client().get("/api/ready").status_code == 503


def test_env_file_values_are_resolved_without_changing_the_process_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("OPENAI_MODEL", raising=False)
    env = tmp_path / "local.env"
    env.write_text(
        "APP_PORT=5101\nENABLE_EDGE_OPERATIONS=true\nOPENAI_MODEL=fixture-model\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("SMART_ENVO_ENV_FILE", str(env))
    monkeypatch.setenv("APP_PORT", "5102")
    monkeypatch.delenv("ENABLE_EDGE_OPERATIONS", raising=False)

    app = create_app()

    assert app.config["ENABLE_EDGE_OPERATIONS"] is True
    assert app.config["APP_PORT"] == 5102
    with app.app_context():
        assert get_openai_config()[1] == "fixture-model"
    assert get_openai_config()[1] != "fixture-model"


def test_only_explicit_true_enables_edge_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SMART_ENVO_ENV_FILE", str(tmp_path / "missing.env"))
    monkeypatch.setenv("ENABLE_EDGE_OPERATIONS", "yes")

    assert create_app().config["ENABLE_EDGE_OPERATIONS"] is False


@pytest.mark.parametrize(
    ("method", "path"), [("GET", "/api/devices"), ("POST", "/api/devices/sync")]
)
def test_edge_routes_are_rejected_before_their_handlers_run(
    app: Flask, monkeypatch: pytest.MonkeyPatch, method: str, path: str
) -> None:
    rule = next(rule for rule in app.url_map.iter_rules() if rule.rule == path)

    def unexpected_call() -> None:
        pytest.fail("An edge handler was invoked in software mode")

    monkeypatch.setitem(app.view_functions, rule.endpoint, unexpected_call)
    response = app.test_client().open(path, method=method, headers={"X-API-Key": _ADMIN_KEY})

    assert response.status_code == 503
    assert response.get_json() == {"ok": False, "error": "Edge operations are disabled"}
    assert app.test_client().get("/missing").status_code == 404


@pytest.mark.parametrize(
    "headers", [{"X-API-Key": _ADMIN_KEY}, {"Authorization": f"Bearer {_ADMIN_KEY}"}]
)
def test_api_key_can_verify_identity_on_an_empty_database(
    app: Flask, headers: dict[str, str]
) -> None:
    _initialize(app)

    response = app.test_client().get("/api/me", headers=headers)

    assert response.status_code == 200
    assert response.get_json()["user"]["auth_provider"] == "api_key"
    assert response.get_json()["user"]["role"] == "super_admin"


def test_missing_keys_and_wrong_credentials_fail_closed(app: Flask) -> None:
    client = app.test_client()
    assert client.get("/api/me").status_code == 401
    assert client.get("/api/me", headers={"X-API-Key": "wrong"}).status_code == 401
    app.config["ADMIN_API_KEY"] = ""
    assert client.get("/api/me", headers={"X-API-Key": _ADMIN_KEY}).status_code == 401
    app.config["FRONTEND_SHARED_SECRET"] = ""
    headers = {"X-User-Email": "operator@example.invalid", "X-Frontend-Secret": _FRONTEND_SECRET}
    assert client.get("/api/me", headers=headers).status_code == 401


@pytest.mark.parametrize(
    ("role", "active", "status"), [("admin", 1, 200), ("admin", 0, 401), ("viewer", 1, 403)]
)
def test_trusted_frontend_resolves_active_admin_roles(
    app: Flask, role: str, active: int, status: int
) -> None:
    _initialize(app)
    address = "operator@example.invalid"
    with app.app_context(), closing(get_db()) as conn, conn:
        conn.execute(
            "INSERT INTO users (name, email, role, active, created_at) "
            "VALUES ('Demo Operator', ?, ?, ?, datetime('now'))",
            (address, role, active),
        )

    headers = {"X-User-Email": address.upper(), "X-Frontend-Secret": _FRONTEND_SECRET}
    response = app.test_client().get("/api/me", headers=headers)

    assert response.status_code == status
    if status == 200:
        assert response.get_json()["user"]["email"] == address
        app.config["TRUST_FRONTEND_EMAIL_AUTH"] = False
        assert app.test_client().get("/api/me", headers=headers).status_code == 401

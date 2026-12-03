from flask import Flask

from smartfirewall import http_rate_limit
from smartfirewall.http_rate_limit import install_rate_limit


def test_api_rate_limit_preserves_health_and_resets(monkeypatch):
    now = 100.0
    monkeypatch.setattr(http_rate_limit, "monotonic", lambda: now)
    app = Flask(__name__)
    install_rate_limit(app, limit=2, window_seconds=10)
    app.add_url_rule("/api/me", "me", lambda: {"ok": True})
    app.add_url_rule("/api/health", "health", lambda: {"ok": True})
    client = app.test_client()

    assert client.get("/api/me").status_code == 200
    assert client.get("/api/me").status_code == 200
    limited = client.get("/api/me")
    assert limited.status_code == 429
    assert limited.headers["Retry-After"] == "10"
    assert client.get("/api/health").status_code == 200

    now = 111.0
    assert client.get("/api/me").status_code == 200

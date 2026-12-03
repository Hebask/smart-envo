"""Flask factory for Smart Envo's API."""

from __future__ import annotations

from collections.abc import Mapping

import click
from flask import Flask, jsonify, request
from flask.typing import ResponseReturnValue

from .config import load_config
from .db import init_db
from .http_rate_limit import install_rate_limit

_SOFTWARE_ENDPOINTS = frozenset({"health.health", "health.ready", "users.me"})


def create_app(config: Mapping[str, object] | None = None) -> Flask:
    app = Flask(__name__, static_folder=None)
    load_config(app, config)
    install_rate_limit(app)

    from .routes.activity_logs import bp as activity_logs_bp
    from .routes.alerts import bp as alerts_bp
    from .routes.analysis import bp as analysis_bp
    from .routes.audit import bp as audit_bp
    from .routes.backup_restore import bp as backup_restore_bp
    from .routes.dashboard import bp as dashboard_bp
    from .routes.debug import bp as debug_bp
    from .routes.devices import bp as devices_bp
    from .routes.domains import bp as domains_bp
    from .routes.groups import bp as groups_bp
    from .routes.health import bp as health_bp
    from .routes.managed_users import bp as managed_users_bp
    from .routes.schedules import bp as schedules_bp
    from .routes.services_cfg import bp as services_cfg_bp
    from .routes.settings_cfg import bp as settings_cfg_bp
    from .routes.usage import bp as usage_bp
    from .routes.users import bp as users_bp

    for blueprint in (
        health_bp,
        debug_bp,
        devices_bp,
        groups_bp,
        domains_bp,
        schedules_bp,
        audit_bp,
        alerts_bp,
        dashboard_bp,
        usage_bp,
        analysis_bp,
        users_bp,
        services_cfg_bp,
        settings_cfg_bp,
        backup_restore_bp,
        activity_logs_bp,
        managed_users_bp,
    ):
        app.register_blueprint(blueprint)

    if app.config["ENABLE_EDGE_OPERATIONS"] is not True:

        @app.before_request
        def restrict_software_requests() -> ResponseReturnValue | None:
            if request.endpoint and request.endpoint not in _SOFTWARE_ENDPOINTS:
                return jsonify({"ok": False, "error": "Edge operations are disabled"}), 503
            return None

    @app.cli.command("init-db")
    def init_db_command() -> None:
        """Initialize or migrate the configured SQLite database."""

        init_db()
        click.echo("Initialized SQLite storage.")

    return app

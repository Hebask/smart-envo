from __future__ import annotations

from flask import Blueprint, jsonify
from flask.typing import ResponseReturnValue

from smartfirewall.db import database_is_ready

bp = Blueprint("health", __name__)


@bp.get("/api/health")
def health() -> ResponseReturnValue:
    return jsonify({"ok": True})


@bp.get("/api/ready")
def ready() -> ResponseReturnValue:
    if database_is_ready():
        return jsonify({"ok": True, "database": "ready"})
    return jsonify({"ok": False, "database": "unavailable"}), 503

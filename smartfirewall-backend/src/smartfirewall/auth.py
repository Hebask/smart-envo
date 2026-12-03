"""Admin API-key and trusted frontend authorization."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import closing
from functools import wraps
from hmac import compare_digest
from typing import Any, ParamSpec

from flask import current_app, g, jsonify, request
from flask.typing import ResponseReturnValue

from smartfirewall.db import get_db

_P = ParamSpec("_P")


def _get_supplied_api_key() -> str | None:
    key = request.headers.get("X-API-Key")
    if key:
        return key.strip()

    authorization = request.headers.get("Authorization", "")
    if authorization.lower().startswith("bearer "):
        return authorization.split(" ", 1)[1].strip()
    return None


def _secret_matches(expected: str, supplied: str | None) -> bool:
    return bool(expected and supplied and compare_digest(expected.encode(), supplied.encode()))


def _frontend_secret_is_valid() -> bool:
    if current_app.config["TRUST_FRONTEND_EMAIL_AUTH"] is not True:
        return False

    expected = current_app.config["FRONTEND_SHARED_SECRET"].strip()
    supplied = request.headers.get("X-Frontend-Secret", "").strip()
    return _secret_matches(expected, supplied)


def _load_user_by_email(email: str) -> dict[str, Any] | None:
    with closing(get_db()) as conn:
        row = conn.execute(
            "SELECT * FROM users WHERE lower(email) = ? AND active = 1 LIMIT 1",
            (email,),
        ).fetchone()
    return dict(row) if row else None


def get_current_user() -> dict[str, Any] | None:
    """Resolve an administrator key or an active, trusted frontend identity."""

    if _secret_matches(current_app.config["ADMIN_API_KEY"], _get_supplied_api_key()):
        return {
            "id": 0,
            "name": "API Key Admin",
            "email": "api-key@local",
            "role": "super_admin",
            "auth_provider": "api_key",
            "active": 1,
            "created_at": "",
            "last_login": "",
        }

    email = request.headers.get("X-User-Email", "").strip().lower()
    if email and _frontend_secret_is_valid():
        return _load_user_by_email(email)
    return None


def _require_roles(
    fn: Callable[_P, ResponseReturnValue], roles: tuple[str, ...]
) -> Callable[_P, ResponseReturnValue]:
    @wraps(fn)
    def wrapper(*args: _P.args, **kwargs: _P.kwargs) -> ResponseReturnValue:
        user = get_current_user()
        if not user:
            return jsonify({"ok": False, "error": "Unauthorized"}), 401
        if user.get("role") not in roles:
            return jsonify({"ok": False, "error": "Forbidden"}), 403

        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def require_admin(fn: Callable[_P, ResponseReturnValue]) -> Callable[_P, ResponseReturnValue]:
    return _require_roles(fn, ("admin", "super_admin"))


def require_super_admin(fn: Callable[_P, ResponseReturnValue]) -> Callable[_P, ResponseReturnValue]:
    return _require_roles(fn, ("super_admin",))

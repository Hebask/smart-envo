from __future__ import annotations

from math import ceil
from threading import Lock
from time import monotonic

from flask import Flask, Response, jsonify, request


def install_rate_limit(app: Flask, *, limit: int = 60, window_seconds: int = 60) -> None:
    counts: dict[str, int] = {}
    end = 0.0
    lock = Lock()

    @app.before_request
    def throttle_api() -> Response | None:
        nonlocal end
        if (
            not request.path.startswith("/api/")
            or request.path in {"/api/health", "/api/ready"}
            or request.method == "OPTIONS"
        ):
            return None

        address = request.remote_addr or "unknown"
        with lock:
            now = monotonic()
            if now >= end:
                counts.clear()
                end = now + window_seconds
            seen = counts.get(address, 0)
            capacity_reached = address not in counts and len(counts) >= 4096
            if seen < limit and not capacity_reached:
                counts[address] = seen + 1
                return None
            retry_after = max(1, ceil(end - now))

        response = jsonify(ok=False, error="Request limit reached. Try again later.")
        response.status_code = 429
        response.headers["Retry-After"] = str(retry_after)
        return response

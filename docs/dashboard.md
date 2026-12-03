# Optional Flask dashboard

The dashboard is a separate application. Its login page can run on loopback. A working dashboard also needs the backend, a trusted dashboard secret, and an active admin account in the backend database.

Install the dashboard's pinned dependencies into a separate environment.

```bash
uv venv --python 3.12 smartfirewall-frontend/.venv
uv pip install --python smartfirewall-frontend/.venv/bin/python \
    -r smartfirewall-frontend/requirements.txt
```

Copy `smartfirewall-frontend/.env.example` to `smartfirewall-frontend/.env` and restrict the file to its owner. Set `API_BASE` to the reachable backend URL, set a distinct `FLASK_SECRET_KEY` for sessions, and use matching values for the dashboard's `FRONTEND_SECRET` and the backend's `FRONTEND_SHARED_SECRET`. Enable `TRUST_FRONTEND_EMAIL_AUTH` on the backend only for this configured dashboard connection.

Choose a login method and configure it locally. Local login uses `LOCAL_LOGIN_ENABLED`, `LOCAL_ADMIN_EMAIL`, and `LOCAL_ADMIN_PASSWORD`. OAuth uses `GOOGLE_CLIENT_ID` and `GOOGLE_CLIENT_SECRET` with a registered callback. Set `LOCAL_LOGIN_ENABLED=false` when using OAuth alone. The authenticated email must match an active admin in SQLite.

For local inspection, bind the Flask development server to loopback.

```bash
smartfirewall-frontend/.venv/bin/python -m flask \
    --app smartfirewall-frontend/app.py run --host 127.0.0.1 --port 8080
```

The software backend demo exposes health and identity routes. A Pi installation with edge operations enabled is required for dashboard workflows that apply policies or use captured activity. Verify your session, proxy, TLS, and cookie configuration before allowing remote access.

# Changelog

## 0.1.0

- Package the Flask backend under `smartfirewall-backend/src/smartfirewall` with locked dependencies.
- Provide explicit SQLite initialization, readiness checks, and a loopback-bound Compose demo.
- Require explicit edge mode for the policy scheduler, DNS observer, and host operations.
- Add automated software verification and a manual Raspberry Pi verification and rollback runbook.
- Read optional smoke credentials from the environment and add a separate dashboard dependency manifest.

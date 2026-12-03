# Raspberry Pi verification and rollback

The Docker and pytest suites check the software path. Enforcement, scheduled rule application, and live DNS observation remain pending a controlled run on a Raspberry Pi. Record the actual hardware, OS version, and outcomes before making deployment claims.

## Prepare the test environment

1. Use an isolated test network with a dedicated client and physical or out-of-band access to the Pi. Record the Pi model, architecture, Raspberry Pi OS version, kernel release, and interface names.
2. Record how the host manages firewall and DNS configuration. Export the existing rule and DNS state and back up the SQLite database using your established procedures. Confirm you can recover the host independently of the administration network.
3. Start with a clean test database or a sanitized copy. Set `ENABLE_EDGE_OPERATIONS=true` only for this host's deployment. Configure the interface, path, and service settings in an owner-readable env file. Set a runtime admin key and any dashboard secrets through local configuration.
4. Run `uv run flask --app smartfirewall:create_app init-db` with the Pi's config before launching the API or edge workers. Verify disk permissions and readiness from the intended admin network.

## Run the processes

Start the API with Gunicorn and run one scheduler and one DNS observer as separately supervised processes. Use the deployment's configured privileges for the two edge workers. The API can bind to loopback behind the project's trusted local proxy.

```bash
uv run gunicorn --chdir smartfirewall-backend --bind 127.0.0.1:5000 wsgi:app
```

Run the worker commands in separate supervised contexts using the same database configuration. Schedule a single copy of each worker.

```bash
uv run python -m smartfirewall.scheduler
uv run python smartfirewall-backend/dns_sniffer_runner.py
```

The scheduler's optional `--ai-reports` feature requires its own configured provider and authorization to send the selected data. Leave this disabled for the base verification.

## Record verification results

| Check | Evidence to capture | Status |
| --- | --- | --- |
| Start and authenticate | `/api/health`, `/api/ready`, and a protected API response. | Pending on hardware |
| Policy application | One isolated client, one controlled policy, the expected effect, and the result after removing it. | Pending on hardware |
| Scheduled policy | A known time window, scheduler logs, and observations before, during, and after the window. | Pending on hardware |
| DNS observation | One synthetic test query and the resulting activity record with network identifiers redacted. | Pending on hardware |
| Recovery | Previous host state restored and independent administration access confirmed. | Pending on hardware |

## Roll back

Pause new policy changes and stop the scheduler and DNS observer. Use the out-of-band console to restore the verified pre-test firewall and DNS configuration if needed. After stopping writers, restore the SQLite backup with the correct file ownership. Restart only the intended processes. Recheck administration access, DNS resolution, and API readiness. Record any differences between the restored and expected state before widening access.

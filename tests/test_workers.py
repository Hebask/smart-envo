import runpy
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask, current_app

import smartfirewall
from smartfirewall import scheduler

BACKEND = Path(__file__).resolve().parents[1] / "smartfirewall-backend"


def test_entrypoints_leave_only_the_wsgi_application_on_import(monkeypatch):
    app = Mock()
    factory = Mock(return_value=app)
    monkeypatch.setattr(smartfirewall, "create_app", factory)

    runpy.run_path(str(BACKEND / "run.py"))
    runpy.run_path(str(BACKEND / "dns_sniffer_runner.py"))
    factory.assert_not_called()

    wsgi = runpy.run_path(str(BACKEND / "wsgi.py"))
    assert wsgi["app"] is app
    factory.assert_called_once_with()
    assert not app.mock_calls


def test_development_entrypoint_binds_to_loopback(monkeypatch):
    app = Mock(config={"APP_PORT": 5050})
    monkeypatch.setattr(smartfirewall, "create_app", lambda: app)

    runpy.run_path(str(BACKEND / "run.py"))["main"]()

    app.run.assert_called_once_with(host="127.0.0.1", port=5050, debug=False, use_reloader=False)


@pytest.mark.parametrize("enabled", [False, True])
def test_dns_worker_requires_edge_mode_and_has_configured_context(monkeypatch, enabled):
    app = Flask(__name__)
    app.config["ENABLE_EDGE_OPERATIONS"] = enabled

    def check_context():
        assert current_app.config["ENABLE_EDGE_OPERATIONS"] is True

    start = Mock(side_effect=check_context)
    monkeypatch.setattr(smartfirewall, "create_app", lambda: app)
    monkeypatch.setitem(
        sys.modules, "smartfirewall.dns_sniffer", SimpleNamespace(start_sniffer=start)
    )
    main = runpy.run_path(str(BACKEND / "dns_sniffer_runner.py"))["main"]

    if enabled:
        main()
        start.assert_called_once_with()
    else:
        with pytest.raises(SystemExit, match="ENABLE_EDGE_OPERATIONS=true"):
            main()
        start.assert_not_called()


def test_scheduler_is_disabled_in_software_mode(monkeypatch, capsys):
    app = Flask(__name__)
    app.config["ENABLE_EDGE_OPERATIONS"] = False
    make_scheduler = Mock()
    monkeypatch.setattr(scheduler, "create_app", lambda: app)
    monkeypatch.setattr(scheduler, "BlockingScheduler", make_scheduler)

    with pytest.raises(SystemExit) as stopped:
        scheduler.main([])

    assert stopped.value.code == 2
    assert "ENABLE_EDGE_OPERATIONS=true" in capsys.readouterr().err
    make_scheduler.assert_not_called()


@pytest.mark.parametrize("include_reports", [False, True])
def test_dedicated_scheduler_registers_existing_jobs_with_worker_context(
    monkeypatch, include_reports
):
    app = Flask(__name__)
    app.config["ENABLE_EDGE_OPERATIONS"] = True

    def check_context(*args):
        assert current_app.config["ENABLE_EDGE_OPERATIONS"] is True

    policy = Mock(side_effect=check_context)
    usage = Mock(side_effect=check_context)
    reports = Mock(side_effect=check_context)
    monitoring = Mock(return_value=True)
    monkeypatch.setitem(
        sys.modules,
        "smartfirewall.services.policy",
        SimpleNamespace(enforce_policies_periodic=policy),
    )
    monkeypatch.setitem(
        sys.modules,
        "smartfirewall.services.runtime_settings",
        SimpleNamespace(is_setting_enabled=monitoring),
    )
    monkeypatch.setitem(
        sys.modules,
        "smartfirewall.services.usage",
        SimpleNamespace(collect_usage_snapshot=usage),
    )
    monkeypatch.setitem(
        sys.modules,
        "smartfirewall.services.ai_user_reports",
        SimpleNamespace(generate_and_store_all_managed_user_reports=reports),
    )
    process = Mock()
    monkeypatch.setattr(scheduler, "create_app", lambda: app)
    monkeypatch.setattr(scheduler, "BlockingScheduler", lambda: process)

    scheduler.main(["--ai-reports"] if include_reports else [])

    jobs = {call.kwargs["id"]: call for call in process.add_job.call_args_list}
    assert set(jobs) == (
        {"policy_job", "usage_job", "ai_reports_job"}
        if include_reports
        else {"policy_job", "usage_job"}
    )
    assert jobs["policy_job"].kwargs["minutes"] == jobs["usage_job"].kwargs["minutes"] == 1
    jobs["policy_job"].args[0]()
    jobs["usage_job"].args[0]()
    policy.assert_called_once_with()
    usage.assert_called_once_with()
    monitoring.assert_called_once_with("realtime_monitoring_enabled", True)

    if include_reports:
        assert jobs["ai_reports_job"].kwargs["hours"] == 12
        jobs["ai_reports_job"].args[0]()
        assert [call.args for call in reports.call_args_list] == [(7,), (30,)]
    else:
        reports.assert_not_called()
    process.start.assert_called_once_with()

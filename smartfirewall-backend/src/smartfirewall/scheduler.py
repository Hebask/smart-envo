"""Run the edge policy and usage scheduler in a dedicated process."""

import argparse
import logging
from collections.abc import Sequence

from apscheduler.schedulers.blocking import BlockingScheduler  # type: ignore[import-untyped]

from smartfirewall import create_app

logger = logging.getLogger(__name__)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ai-reports", action="store_true", help="Enable model-based reports.")
    options = parser.parse_args(argv)

    app = create_app()
    if app.config["ENABLE_EDGE_OPERATIONS"] is not True:
        parser.error("The scheduler requires ENABLE_EDGE_OPERATIONS=true")

    from smartfirewall.services.policy import enforce_policies_periodic
    from smartfirewall.services.runtime_settings import is_setting_enabled
    from smartfirewall.services.usage import collect_usage_snapshot

    def policy_job() -> None:
        with app.app_context():
            enforce_policies_periodic()

    def usage_job() -> None:
        with app.app_context():
            if is_setting_enabled("realtime_monitoring_enabled", True):
                collect_usage_snapshot()

    def ai_reports_job() -> None:
        from smartfirewall.services.ai_user_reports import (
            generate_and_store_all_managed_user_reports,
        )

        with app.app_context():
            try:
                generate_and_store_all_managed_user_reports(7)
                generate_and_store_all_managed_user_reports(30)
            except Exception as error:
                logger.error("scheduled_ai_report_failed error_type=%s", type(error).__name__)

    scheduler = BlockingScheduler()
    scheduler.add_job(policy_job, "interval", minutes=1, id="policy_job", replace_existing=True)
    scheduler.add_job(usage_job, "interval", minutes=1, id="usage_job", replace_existing=True)
    if options.ai_reports:
        scheduler.add_job(
            ai_reports_job, "interval", hours=12, id="ai_reports_job", replace_existing=True
        )
    scheduler.start()


if __name__ == "__main__":
    main()

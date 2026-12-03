import pytest

from smartfirewall.services import policy


@pytest.mark.parametrize(
    ("start", "end", "current", "allowed"),
    [
        ("09:00", "17:00", "09:00", True),
        ("09:00", "17:00", "17:00", True),
        ("09:00", "17:00", "17:01", False),
        ("22:00", "06:00", "23:59", True),
        ("22:00", "06:00", "00:00", True),
        ("22:00", "06:00", "12:00", False),
    ],
)
def test_policy_window(start, end, current, allowed):
    assert policy.time_in_window(start, end, current) is allowed


def test_pending_device_action_respects_approval_and_config(monkeypatch):
    monkeypatch.setattr(policy, "is_setting_enabled", lambda *_: False)
    assert policy.pending_should_block(approved=1, manual_block=1) is False
    assert policy.pending_should_block(approved=0, manual_block=0) is False
    assert policy.pending_should_block(approved=0, manual_block=1) is True

    monkeypatch.setattr(policy, "is_setting_enabled", lambda *_: True)
    assert policy.pending_should_block(approved=0, manual_block=0) is True

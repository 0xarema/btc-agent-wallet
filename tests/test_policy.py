from datetime import datetime, timedelta, timezone

from policy import HistoryEntry, Policy, check, window_usage

NOW = datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc)
ADDR = "tb1qr3az57pxl8z7q6d9q7v0fmeaphuwe3z0ghvkjr457ch4vqwmtkasmn0gme"
OTHER = "tb1qfd7fatk9l5q75yqft27jsn4uehtkl4eyhalgusnccwtcha362ywskv2che"


def make_policy(**kw):
    base = dict(max_per_tx_sats=100_000, max_per_window_sats=200_000,
                window_seconds=86_400, allowlist=[ADDR],
                expires_at=NOW + timedelta(days=30), approval_mode=True)
    base.update(kw)
    return Policy(**base)


def test_allow_within_policy_requires_approval():
    d = check(make_policy(), 50_000, ADDR, NOW, [])
    assert d.allowed and d.requires_approval


def test_deny_expired():
    d = check(make_policy(expires_at=NOW - timedelta(seconds=1)),
              1_000, ADDR, NOW, [])
    assert not d.allowed and "expired" in d.reason


def test_deny_not_allowlisted_and_empty_allowlist():
    assert not check(make_policy(), 1_000, OTHER, NOW, []).allowed
    assert not check(make_policy(allowlist=[]), 1_000, ADDR, NOW, []).allowed


def test_change_output_exempt_from_allowlist():
    d = check(make_policy(), 1_000, OTHER, NOW, [], is_change=True)
    assert d.allowed


def test_deny_over_per_tx_cap():
    assert check(make_policy(), 100_000, ADDR, NOW, []).allowed
    assert not check(make_policy(), 100_001, ADDR, NOW, []).allowed


def test_deny_over_window_cap_and_boundary():
    history = [HistoryEntry(150_000, ADDR, NOW - timedelta(hours=1))]
    assert check(make_policy(), 50_000, ADDR, NOW, history).allowed
    assert not check(make_policy(), 50_001, ADDR, NOW, history).allowed
    # Entry exactly at/older than window edge no longer counts.
    old = [HistoryEntry(200_000, ADDR, NOW - timedelta(seconds=86_401))]
    assert window_usage(make_policy(), NOW, old) == 0
    assert check(make_policy(), 100_000, ADDR, NOW, old).allowed


def test_deny_nonpositive():
    assert not check(make_policy(), 0, ADDR, NOW, []).allowed
    assert not check(make_policy(), -5, ADDR, NOW, []).allowed

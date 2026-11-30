"""Startup catch-up cadence of the background refresh loop.

Proton Bridge keeps indexing mail after it starts, so a refresh that runs right
after startup can miss mail. The loop must re-poll quickly while CERT-TR is
still returning more mail (or IMAP is still failing), then settle back to
REFRESH_INTERVAL.
"""

import asyncio
from unittest.mock import MagicMock, patch

from advisory_rss.config.settings import Settings
from advisory_rss.server.app import background_refresh_loop


class _StopLoop(Exception):
    pass


def _settings() -> Settings:
    return Settings(
        _env_file=None,
        ENABLE_CERT_TR="true",
        PROTON_BRIDGE_EMAIL="a@proton.me",
        PROTON_BRIDGE_PASSWORD="p",
    )


def _run_loop(raw_sequence: list[int], error_sequence: list[int]) -> list[int]:
    """Run the loop until `stop_after` sleeps and return the sleep durations."""
    sleeps: list[int] = []
    raws = list(raw_sequence)
    errs = list(error_sequence)

    async def fake_sleep(seconds: float) -> None:
        sleeps.append(int(seconds))
        # Stop once the loop settles back to the normal interval
        if seconds >= 600:
            raise _StopLoop

    src = MagicMock()

    def fake_fetch_all():
        raw = raws.pop(0) if raws else 0
        err_count = errs.pop(0) if errs else 0
        return [MagicMock()], {"raw_fetched": raw, "errors": ["x"] * err_count}

    src.return_value.fetch_all.side_effect = fake_fetch_all

    with (
        patch("advisory_rss.server.app.asyncio.sleep", side_effect=fake_sleep),
        patch("advisory_rss.server.app.load_token", return_value=None),
        patch("advisory_rss.cert_tr.source.CertTrSource", src),
    ):
        try:
            asyncio.run(background_refresh_loop(_settings(), MagicMock()))
        except _StopLoop:
            pass
    return sleeps


def test_catchup_while_bridge_still_indexing():
    # 5 -> 7 -> 7: one extra 60s pass after growth, then the normal interval.
    sleeps = _run_loop(raw_sequence=[5], error_sequence=[0])
    assert sleeps == [2, 60, 600]

    sleeps = _run_loop(raw_sequence=[5, 7, 7], error_sequence=[0, 0, 0])
    assert sleeps == [2, 60, 60, 600]


def test_catchup_while_imap_failing():
    # IMAP down on startup -> retry quickly, then fall back to the interval.
    sleeps = _run_loop(raw_sequence=[0], error_sequence=[1] * 20)
    assert sleeps[0] == 2
    assert sleeps[-1] == 600
    # bounded: never more than STARTUP_CATCHUP_MAX_PASSES extra passes
    from advisory_rss.server.app import STARTUP_CATCHUP_MAX_PASSES

    assert sleeps.count(60) == STARTUP_CATCHUP_MAX_PASSES

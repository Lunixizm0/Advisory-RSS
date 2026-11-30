"""Cache storage for CERT-TR submission report events."""

from advisory_rss.cache.models import CertTrReportEvent
from advisory_rss.cache.store import CacheStore


def _event(key: str, report: str, phase: str, at: str, **extra) -> CertTrReportEvent:
    return CertTrReportEvent(
        event_key=key,
        report_key=report,
        phase=phase,
        event_at=at,
        subject=extra.pop("subject", f"subject {key}"),
        **extra,
    )


def test_upsert_is_idempotent_and_reports_new_rows(tmp_path):
    cache = CacheStore(tmp_path / "reports.db")
    events = [
        _event("<a@x>", "case:eta-register|cwe-798", "received", "2026-11-20T14:36:38+00:00"),
        _event("<b@x>", "case:eta-register|cwe-798", "evidence_requested", "2026-11-23T12:29:31+00:00"),
    ]
    assert cache.upsert_report_events(events) == 2
    assert cache.upsert_report_events(events) == 0
    assert cache.count_reports() == 1

    loaded = cache.load_report_events()
    assert [e.event_key for e in loaded] == ["<a@x>", "<b@x>"]
    assert loaded[1].phase == "evidence_requested"


def test_load_report_events_filters_by_report_and_orders_by_time(tmp_path):
    cache = CacheStore(tmp_path / "reports.db")
    cache.upsert_report_events(
        [
            _event("<late@x>", "case:a|cwe-1", "cve_assigned", "2026-11-25T07:15:57+00:00"),
            _event("<early@x>", "case:a|cwe-1", "received", "2026-11-20T07:00:00+00:00"),
            _event("<other@x>", "case:b|cwe-2", "rejected", "2026-11-21T07:00:00+00:00"),
        ]
    )
    events = cache.load_report_events("case:a|cwe-1")
    assert [e.event_key for e in events] == ["<early@x>", "<late@x>"]


def test_phase_update_keeps_row_count(tmp_path):
    cache = CacheStore(tmp_path / "reports.db")
    cache.upsert_report_events([_event("<a@x>", "case:a|cwe-1", "received", "2026-11-20T07:00:00+00:00")])
    cache.upsert_report_events(
        [_event("<a@x>", "case:a|cwe-1", "evidence_requested", "2026-11-20T07:00:00+00:00")]
    )
    events = cache.load_report_events()
    assert len(events) == 1
    assert events[0].phase == "evidence_requested"


def test_clear_drops_report_events(tmp_path):
    cache = CacheStore(tmp_path / "reports.db")
    cache.upsert_report_events([_event("<a@x>", "case:a|cwe-1", "received", "2026-11-20T07:00:00+00:00")])
    cache.clear()
    assert cache.load_report_events() == []
    assert cache.count_reports() == 0

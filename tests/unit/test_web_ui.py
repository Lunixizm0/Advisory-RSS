"""Minimal web UI: list page, detail page (full mail) and publication confirmation."""

import logging
import re
import sqlite3
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient

from advisory_rss.cache.models import CertTrReportEvent, NormalizedAdvisory
from advisory_rss.cache.store import CacheStore
from advisory_rss.config.settings import Settings
from advisory_rss.server.app import create_app
from advisory_rss.web.views import _valid_advisory_id

MAIL_BODY = (
    'Merhaba,\n\nTUBITAK BILGEM firmasının "pardus-update" ürününde tespit edilen '
    "CWE-494 zafiyetine ilişkin CVE-2026-114350 kodu tahsis edilmiştir.\n"
)


def _cert_tr_adv() -> NormalizedAdvisory:
    return NormalizedAdvisory(
        ghsa_id="CERT-TR-CVE-2026-114350",
        cve_id="CVE-2026-114350",
        summary="pardus-update: CVE-2026-114350 (CWE-494)",
        description=MAIL_BODY,
        severity=None,
        package_name="pardus-update",
        published_at=datetime(2026, 10, 21, 8, 44, tzinfo=UTC),
        updated_at=datetime(2026, 10, 21, 8, 44, tzinfo=UTC),
        html_url="https://nvd.nist.gov/vuln/detail/CVE-2026-114350",
        references=[
            "https://nvd.nist.gov/vuln/detail/CVE-2026-114350",
            "https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-114350",
        ],
        author_login="cve@siberguvenlik.gov.tr",
        identifiers=[{"type": "CWE", "value": "CWE-494"}],
        state="cve_assigned",
        source="cert-tr",
        raw={
            "message_id": "<abc@siberguvenlik.gov.tr>",
            "subject": "Zafiyet Bildiriminiz Hakkında (CVE-2026-114350)",
            "from": "Ürün Güvenliği Koordinasyon Ekibi <cve@siberguvenlik.gov.tr>",
            "reply_to": "cve@siberguvenlik.gov.tr",
            "date": "Wed, 21 Oct 2026 08:44:36 +0000",
            "in_reply_to": "",
            "references": [],
            "cves": ["CVE-2026-114350"],
            "cwe": "CWE-494",
            "product": "pardus-update",
            "html_raw_snippet": "<html><body>Merhaba</body></html>",
            "plain_snippet": MAIL_BODY,
        },
    )


@pytest.fixture()
def client(tmp_path):
    db = tmp_path / "ui.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    cache.upsert_advisories([_cert_tr_adv()])
    cache.upsert_report_events(
        [
            CertTrReportEvent(
                event_key="<evidence@siberguvenlik.gov.tr>",
                report_key="case:eta-register|cwe-798",
                phase="evidence_requested",
                event_at="2026-11-25T07:49:20+00:00",
                subject="Zafiyet Bildiriminiz Hakkında",
                summary="Ek teknik kanıtların 3 iş günü içerisinde iletilmesi gerekmektedir.",
                product="eta-register",
                cwe="CWE-798",
                deadline_at="2026-11-30T07:49:20+00:00",
            ),
            CertTrReportEvent(
                event_key="<rejected@siberguvenlik.gov.tr>",
                report_key="case:pardus-update|cwe-494",
                phase="rejected",
                event_at="2026-10-19T07:27:00+00:00",
                subject="Zafiyet bildiriminiz hakkında",
                summary="Kanıtlar bulunmadığı için işlem yapılmayacaktır.",
                product="pardus-update",
                cwe="CWE-494",
            ),
        ]
    )
    app = create_app(settings, cache)
    return TestClient(app)


def _token(html: str) -> str:
    m = re.search(r'name="token" value="([0-9a-f]+)"', html)
    assert m, "no CSRF token in page"
    return m.group(1)


def test_index_links_to_submissions(client):
    r = client.get("/")
    assert r.status_code == 200
    assert 'href="/reports"' in r.text


def test_reports_list_shows_phases_and_deadline(client):
    r = client.get("/reports")
    assert r.status_code == 200
    assert "eta-register" in r.text
    assert "Evidence requested" in r.text
    assert "Rejected" in r.text
    assert "Due 30.11.2026" in r.text


def test_reports_filter_by_phase(client):
    r = client.get("/reports?phase=rejected")
    assert r.status_code == 200
    assert "pardus-update" in r.text
    assert "eta-register" not in r.text


def test_report_detail_shows_timeline(client):
    r = client.get("/reports/case:eta-register%7Ccwe-798")
    assert r.status_code == 200
    assert "Timeline" in r.text
    assert "CWE-798" in r.text
    assert "3 iş günü" in r.text


def test_report_detail_404_for_unknown_key(client):
    assert client.get("/reports/ticket:missing").status_code == 404


def test_report_subject_is_escaped(tmp_path):
    db = tmp_path / "xss.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    cache.upsert_report_events(
        [
            CertTrReportEvent(
                event_key="<xss@x>",
                report_key="case:x|cwe-1",
                phase="received",
                event_at="2026-11-20T10:00:00+00:00",
                subject="<script>alert(1)</script>",
                summary="<img src=x onerror=alert(2)>",
            )
        ]
    )
    client = TestClient(create_app(settings, cache))
    r = client.get("/reports/case:x%7Ccwe-1")
    assert r.status_code == 200
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;" in r.text
    assert "<img src=x" not in r.text
    assert "&lt;img src=x onerror=alert(2)&gt;" in r.text


def test_report_text_is_rendered_literally(tmp_path):
    db = tmp_path / "literal.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    cache.upsert_report_events(
        [
            CertTrReportEvent(
                event_key="<markup@x>",
                report_key="case:y|cwe-2",
                phase="received",
                event_at="2026-11-20T10:00:00+00:00",
                subject="</script><svg onload=alert(1)>\u202e",
                summary="<b>bold</b> javascript:alert(1)",
            )
        ]
    )
    client = TestClient(create_app(settings, cache))
    r = client.get("/reports/case:y%7Ccwe-2")
    assert r.status_code == 200
    assert "</script>" not in r.text
    assert "<svg" not in r.text
    assert "<b>bold</b>" not in r.text
    assert "\u202e" not in r.text
    assert "&lt;/script&gt;" in r.text


def test_index_lists_advisories_and_links_rss(client):
    r = client.get("/")
    assert r.status_code == 200
    assert "text/html" in r.headers.get("content-type", "")
    assert "pardus-update" in r.text
    # link to the feed
    assert 'href="/rss.xml"' in r.text
    # not published yet
    assert "not published" in r.text.lower()
    assert "CERT-TR" in r.text


def test_index_has_content_security_policy(client):
    r = client.get("/")
    csp = r.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "style-src 'self'" in csp


def test_detail_shows_full_mail(client):
    r = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    assert r.status_code == 200
    # full body (not truncated)
    assert "CVE-2026-114350 kodu tahsis edilmiştir" in r.text
    # headers
    assert "Zafiyet Bildiriminiz" in r.text
    assert "abc@siberguvenlik.gov.tr" in r.text
    # no invented "başvuru id"
    assert "2026-4242" not in r.text
    assert "Başvuru id" not in r.text
    # confirmation UI
    assert "token" in r.text


def test_detail_404_for_unknown(client):
    assert client.get("/ui/a/NOPE").status_code == 404


MALFORMED_IDS = [
    "CERT-TR-CVE-2026-114350%0Aforged",  # log injection attempt
    "CERT-TR-CVE-2026-114350%0D%0Aforged",
    "..%2F..%2Fetc%2Fpasswd",  # path traversal
    "%2F%2Fevil.example.com",  # scheme-relative redirect attempt
    "http:%2F%2Fevil.example.com",
    "CVE-2026-114350",  # not an advisory id
    "CERT-TR-CVE-2026",  # truncated
    "CERT-TR-CVE-2026-114350 extra",
]


@pytest.mark.parametrize("bad_id", MALFORMED_IDS)
def test_malformed_advisory_id_is_rejected(client, bad_id):
    """Untrusted path ids must never reach the cache, the logs or a redirect."""
    assert client.get(f"/ui/a/{bad_id}").status_code == 404
    assert (
        client.post(
            f"/ui/a/{bad_id}/confirm",
            data={"action": "confirm", "token": "deadbeef"},
            follow_redirects=False,
        ).status_code
        == 404
    )


@pytest.mark.parametrize(
    "good_id",
    [
        "CERT-TR-CVE-2026-114350",
        "CERT-TR-CVE-2026-6849",
        "GHSA-9vxv-2649-f3xc",
        "GHSA-test-0001",
    ],
)
def test_valid_advisory_ids_are_accepted(good_id):
    assert _valid_advisory_id(good_id) is True


@pytest.mark.parametrize("bad_id", ["", "NOPE", "GHSA-abc", "CERT-TR-CVE-2026-114350\n"])
def test_invalid_advisory_ids_are_rejected(bad_id):
    assert _valid_advisory_id(bad_id) is False


def test_log_injection_attempt_does_not_forge_log_entry(client, caplog):
    caplog.clear()
    with caplog.at_level(logging.INFO):
        r = client.post(
            "/ui/a/CERT-TR-CVE-2026-114350%0A[forged-entry]/confirm",
            data={"action": "confirm", "token": "deadbeef"},
            follow_redirects=False,
        )
    assert r.status_code == 404
    for record in caplog.records:
        if not record.name.startswith("advisory_rss"):
            continue  # http client logs the raw request line, not our app
        assert "\n" not in record.getMessage()
        assert "[forged-entry]" not in record.getMessage()


def test_confirm_redirects_directly_to_nvd(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    # Confirmed -> NVD record, never the local web URL.
    assert r.headers.get("location") == "https://nvd.nist.gov/vuln/detail/CVE-2026-114350"


def test_confirm_requires_valid_token(client):
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": "deadbeef"},
    )
    assert r.status_code == 403


def test_confirm_then_rss_points_to_nvd(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert "nvd.nist.gov/vuln/detail/CVE-2026-114350" in r.headers.get("location", "")

    # A normal detail URL redirects to NVD; only ?manage=1 shows the local page.
    detail = client.get("/ui/a/CERT-TR-CVE-2026-114350", follow_redirects=False)
    assert detail.status_code == 303
    assert detail.headers.get("location") == ("https://nvd.nist.gov/vuln/detail/CVE-2026-114350")
    manage = client.get("/ui/a/CERT-TR-CVE-2026-114350?manage=1")
    assert manage.status_code == 200
    assert "Revoke confirmation" in manage.text

    # and the feed points to NVD again
    rss = client.get("/rss.xml")
    assert "<link>https://nvd.nist.gov/vuln/detail/CVE-2026-114350</link>" in rss.text
    assert "[YAYINLANMADI]" not in rss.text
    # ...and no longer exposes the local detail page as an item link.
    assert "/ui/a/" not in rss.text


def test_confirmed_index_title_opens_nvd_not_local_ui(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        follow_redirects=False,
    )

    index = client.get("/").text
    assert re.search(
        r'<a href="https://nvd\.nist\.gov/vuln/detail/CVE-2026-114350"'
        r"[^>]*>pardus-update",
        index,
    )
    # A confirmed item exposes only the NVD URL, never the local web URL.
    assert "/ui/a/" not in index


def test_unconfirmed_rss_points_to_local_detail(client):
    rss = client.get("/rss.xml")
    assert "http://127.0.0.1:8765/ui/a/CERT-TR-CVE-2026-114350" in rss.text
    # dead NVD link must not be advertised while unpublished
    assert "<link>https://nvd.nist.gov/vuln/detail/CVE-2026-114350</link>" not in rss.text
    assert "nvd:pending" in rss.text


def test_unconfirm_reverts_to_pending(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        follow_redirects=False,
    )
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "unconfirm", "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    rss = client.get("/rss.xml")
    assert "http://127.0.0.1:8765/ui/a/CERT-TR-CVE-2026-114350" in rss.text


def test_confirm_rejects_cross_origin(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        headers={"Origin": "http://evil.example.com"},
    )
    assert r.status_code == 403


def test_confirm_rejects_github_advisory(client, tmp_path):
    db = tmp_path / "gh.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    cache.upsert_advisories(
        [
            NormalizedAdvisory(
                ghsa_id="GHSA-test-0001",
                summary="gh",
                source="github",
                html_url="https://github.com/advisories/GHSA-test-0001",
            )
        ]
    )
    app = create_app(settings, cache)
    with TestClient(app) as c:
        r = c.post("/ui/a/GHSA-test-0001/confirm", data={"action": "confirm", "token": "x"})
        assert r.status_code == 400


def test_mail_html_is_escaped(tmp_path):
    db = tmp_path / "xss.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    adv = _cert_tr_adv()
    adv.description = "<script>alert(1)</script>\n" + MAIL_BODY
    cache.upsert_advisories([adv])
    app = create_app(settings, cache)
    with TestClient(app) as c:
        r = c.get("/ui/a/CERT-TR-CVE-2026-114350")
        assert "<script>alert(1)</script>" not in r.text
        assert "&lt;script&gt;" in r.text


def test_ui_feed_redirects_to_rss(client):
    r = client.get("/ui/feed", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers.get("location") == "/rss.xml"


def test_health_reports_pending(client):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["cert_tr_count"] == 1
    assert data["cert_tr_pending_count"] == 1
    assert data["web_ui_enabled"] is True


def test_web_ui_can_be_disabled(tmp_path):
    db = tmp_path / "off.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
        enable_web_ui=False,
    )
    cache = CacheStore(db)
    cache.upsert_advisories([_cert_tr_adv()])
    app = create_app(settings, cache)
    with TestClient(app) as c:
        r = c.get("/")
        assert r.status_code == 200
        assert "application/json" in r.headers.get("content-type", "")
        assert c.get("/ui/a/CERT-TR-CVE-2026-114350").status_code == 404
        # the feed still works
        assert c.get("/rss.xml").status_code == 200


def _client_with_both_sources(tmp_path) -> TestClient:
    db = tmp_path / "both.db"
    settings = Settings(
        _env_file=None,
        github_token="ghp_dummy",
        bind_address="127.0.0.1",
        port=8765,
        cache_path=str(db),
    )
    cache = CacheStore(db)
    cache.upsert_advisories(
        [
            _cert_tr_adv(),
            NormalizedAdvisory(
                ghsa_id="GHSA-test-0001",
                summary="github item",
                source="github",
                html_url="https://github.com/advisories/GHSA-test-0001",
            ),
        ]
    )
    return TestClient(create_app(settings, cache))


def test_pending_filter_excludes_github_advisories(tmp_path):
    with _client_with_both_sources(tmp_path) as c:
        r = c.get("/?state=pending")
        assert "pardus-update" in r.text
        assert "github item" not in r.text


def test_pending_filter_with_github_source_does_not_render_empty_list(tmp_path):
    with _client_with_both_sources(tmp_path) as c:
        r = c.get("/?source=github&state=pending")
        # The counter would report pending CERT-TR items, so the list must not be
        # empty just because the GitHub tab was selected.
        assert "pardus-update" in r.text
        assert "github item" not in r.text


def test_confirm_rejects_unknown_action(client):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "delete", "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 400


def test_confirm_db_error_redirects_with_error_flash(client, monkeypatch):
    page = client.get("/ui/a/CERT-TR-CVE-2026-114350")
    token = _token(page.text)

    def boom(self, ghsa_id):
        raise sqlite3.Error("boom")

    monkeypatch.setattr(CacheStore, "confirm_publication", boom)
    r = client.post(
        "/ui/a/CERT-TR-CVE-2026-114350/confirm",
        data={"action": "confirm", "token": token},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/ui/a/CERT-TR-CVE-2026-114350?ok=error"
    page2 = client.get("/ui/a/CERT-TR-CVE-2026-114350?ok=error")
    assert "could not be completed" in page2.text

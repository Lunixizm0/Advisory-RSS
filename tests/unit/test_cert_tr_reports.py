"""CERT-TR submission lifecycle: phase classification and grouping."""

from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import format_datetime

from advisory_rss.cert_tr.reports import (
    build_report_key,
    parse_report_event,
    strip_quoted_reply,
    summarize_report_events,
)

SENDER = "Ürün Güvenliği Koordinasyon Ekibi <cve@siberguvenlik.gov.tr>"
TICKET = "d07f5fe9-be79-4936-bd43-9bab8fda4959"


def _mail(
    subject: str,
    body: str,
    *,
    when: datetime = datetime(2026, 11, 20, 14, 36, 38, tzinfo=UTC),
    message_id: str = "<msg@siberguvenlik.gov.tr>",
    in_reply_to: str | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = SENDER
    msg["To"] = "Lunixizm@proton.me"
    msg["Subject"] = subject
    msg["Date"] = format_datetime(when)
    msg["Message-Id"] = message_id
    if in_reply_to:
        msg["In-Reply-To"] = in_reply_to
    msg.set_content(body)
    return msg.as_bytes()


def test_receipt_mail_is_received_and_grouped_by_ticket():
    raw = _mail(
        f"CVE ID Talebi-{TICKET}",
        "Zafiyet bildiriminiz için teşekkür ederiz. Bildiriminiz Siber Güvenlik "
        "Başkanlığı uzmanlarınca en kısa sürede değerlendirilecektir.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "received"
    assert event.report_key == f"ticket:{TICKET}"


def test_evidence_request_sets_deadline_and_product_key():
    raw = _mail(
        "Zafiyet Bildiriminiz Hakkında",
        'Merhaba, “TÜBİTAK BİLGEM Yazılım Teknolojileri Araştırma Enstitüsü” firmasının '
        '“eta-register” ürününde tespit ettiğiniz “CWE-798 Use of Hard-coded Credentials” '
        "zafiyetine ilişkin başvurunuz ve tarafınızca iletilen kanıtlar incelenmiştir. Bu "
        "hususu açıklığa kavuşturacak ek teknik kanıtların 3 iş günü içerisinde "
        "iletilmesi gerekmektedir.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "evidence_requested"
    assert event.product == "eta-register"
    assert event.cwe == "CWE-798"
    assert event.report_key == "case:eta-register|cwe-798"
    # Friday 20 Nov 2026 + 3 business days -> Wednesday 25 Nov 2026
    assert event.deadline_at == "2026-11-25T14:36:38+00:00"


def test_rejection_without_evidence_is_not_confused_with_review():
    raw = _mail(
        "Zafiyet bildiriminiz hakkında",
        'Merhaba, “pardus-update” ürününde tespit ettiğiniz “CWE-494” zafiyetine ilişkin '
        "başvurunuzda kanıtlar bulunmadığı tespit edilmiştir. Bu nedenle mevcut "
        "başvurunuza ilişkin tarafımızca herhangi bir işlem yapılmayacaktır.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "rejected"
    assert event.deadline_at is None


def test_other_cna_note_is_duplicate_phase():
    raw = _mail(
        "Zafiyet Bildiriminiz Hakkında",
        "Merhaba, ilgili zafiyet için tarafınızca CVE Programı kapsamında başka bir CNA’e "
        "başvuru yapıldığı belirtilmiştir.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "duplicate_cna"


def test_assignment_mail_is_cve_assigned_and_not_published():
    raw = _mail(
        "Zafiyet Bildiriminiz Hakkında (CVE-2026-136698)",
        '“ETA-Kısıt” ürününde tespit ettiğiniz zafiyete ilişkin CVE-2026-136698 kodu '
        "tahsis edilmiştir. Zafiyetin giderilmesini müteakip CVE içeriği doldurulacak ve "
        "ilan edilecektir.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "cve_assigned"
    assert event.cve_id == "CVE-2026-136698"


def test_publication_mail_is_published():
    raw = _mail(
        "Zafiyet Bildiriminiz Hakkında (CVE-2026-92083)",
        "atanan CVE-2026-92083 kodlu zafiyet bildirimi, politikamız kapsamında süreçlerin "
        "tamamlanmasını müteakip ilan edilmiştir. İlgili duyuruya "
        "https://siberguvenlik.gov.tr/guvenlik-bildirimleri/detay/tr-26-1532 adresinden "
        "ulaşabilirsiniz.",
    )
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "published"


def test_quoted_reply_does_not_leak_phase_or_cve():
    body = (
        "Merhaba, Tarafımıza iletmiş olduğunuz zafiyet bildirimine ilişkin değerlendirme "
        "süreci devam etmektedir. Süreç sonuçlandığında bilgilendirme yapılacaktır.\n\n"
        "Gönderen: Lunixizm@proton.me <Lunixizm@proton.me>\n"
        "Konu: CVE ID Talebi-d07f5fe9-be79-4936-bd43-9bab8fda4959\n\n"
        "CVE-2026-138812 kodu tahsis edilmiştir.\n"
    )
    raw = _mail("Ynt: Apache Pulsar Başvurusu", body)
    event = parse_report_event(raw)
    assert event is not None
    assert event.phase == "under_review"
    assert event.cve_id is None


def test_unrelated_mail_returns_none():
    raw = _mail("Haftalık bülten", "Bu haftanın haberleri.")
    assert parse_report_event(raw) is None


def test_strip_quoted_reply_keeps_only_new_text():
    text = "Yeni cevap.\n\nGönderen: biri\nEski metin."
    assert strip_quoted_reply(text) == "Yeni cevap."


def test_same_product_and_cwe_events_form_one_report():
    first = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında",
            '“eta-register” ürününde “CWE-798” zafiyeti için ek teknik kanıt '
            "3 iş günü içerisinde iletilmesi gerekmektedir.",
            when=datetime(2026, 11, 23, 12, 29, 31, tzinfo=UTC),
            message_id="<one@siberguvenlik.gov.tr>",
        )
    )
    second = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında (CVE-2026-138812)",
            '“eta-register” ürününde tespit edilen “CWE-798” zafiyetine ilişkin '
            "CVE-2026-138812 kodu tahsis edilmiştir. İlan edilecektir.",
            when=datetime(2026, 11, 30, 12, 58, 0, tzinfo=UTC),
            message_id="<two@siberguvenlik.gov.tr>",
        )
    )
    assert first is not None and second is not None
    reports = summarize_report_events([second, first])
    assert len(reports) == 1
    report = reports[0]
    assert report.phase == "cve_assigned"
    assert report.cve_id == "CVE-2026-138812"
    assert report.message_count == 2
    assert report.events[0].event_key == "<one@siberguvenlik.gov.tr>"


def test_generic_reminder_does_not_downgrade_cve_assigned():
    assigned = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında (CVE-2026-115658)",
            '“Akıllı Cihaz Yönetimi” ürününde “CWE-863” için CVE-2026-115658 kodu '
            "tahsis edilmiştir. İlan edilecektir.",
            when=datetime(2026, 10, 23, 8, 4, 15, tzinfo=UTC),
            message_id="<assigned@siberguvenlik.gov.tr>",
        )
    )
    reminder = parse_report_event(
        _mail(
            "Ynt: Zafiyet Bildiriminiz Hakkında (CVE-2026-115658)",
            "Zafiyet bildiriminiz hakkında değerlendirme süreci devam etmektedir. "
            "Süreç sonuçlandığında bilgilendirme yapılacaktır.",
            when=datetime(2026, 11, 19, 7, 11, 37, tzinfo=UTC),
            message_id="<reminder@siberguvenlik.gov.tr>",
        )
    )
    assert assigned is not None and reminder is not None
    reports = summarize_report_events([assigned, reminder])
    assert len(reports) == 1
    assert reports[0].phase == "cve_assigned"
    assert reports[0].message_count == 2


def test_generic_reminder_does_not_downgrade_published():
    publication = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında (CVE-2026-92083)",
            '“pardus-image-writer” ürününde “CWE-862” zafiyeti ilan edilmiştir.',
            when=datetime(2026, 11, 12, 14, 43, 15, tzinfo=UTC),
            message_id="<pub@siberguvenlik.gov.tr>",
        )
    )
    reminder = parse_report_event(
        _mail(
            "Ynt: Zafiyet Bildiriminiz Hakkında (CVE-2026-92083)",
            "Değerlendirme süreci devam etmektedir.",
            when=datetime(2026, 11, 20, 8, 0, 0, tzinfo=UTC),
            message_id="<reminder2@siberguvenlik.gov.tr>",
        )
    )
    assert publication is not None and reminder is not None
    report = summarize_report_events([publication, reminder])[0]
    assert report.phase == "published"


def test_deadline_expires_with_phase_change():
    evidence = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında",
            '“eta-register” ürününde “CWE-798” için ek kanıt 3 iş günü içinde.',
            when=datetime(2026, 11, 20, 8, 0, tzinfo=UTC),
            message_id="<e@siberguvenlik.gov.tr>",
        )
    )
    rejected = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında",
            '“eta-register” ürününde “CWE-798” başvurusu kanıt eksikliğinden reddedilmiştir.',
            when=datetime(2026, 11, 27, 8, 0, tzinfo=UTC),
            message_id="<r@siberguvenlik.gov.tr>",
        )
    )
    assert evidence is not None and rejected is not None
    report = summarize_report_events([rejected, evidence])[0]
    assert report.phase == "rejected"
    assert report.deadline_at is None


def test_publication_under_renamed_product_merges_by_cve():
    assignment = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında (CVE-2026-92083)",
            '“pardus-etap-settings” ürününde “CWE-862” zafiyetine ilişkin '
            "CVE-2026-92083 kodu tahsis edilmiştir. İlan edilecektir.",
            when=datetime(2026, 11, 1, 14, 0, 0, tzinfo=UTC),
            message_id="<assign@siberguvenlik.gov.tr>",
        )
    )
    publication = parse_report_event(
        _mail(
            "Zafiyet Bildiriminiz Hakkında (CVE-2026-92083)",
            '“pardus-image-writer” ürününde “CWE-862” zafiyeti ilan edilmiştir.',
            when=datetime(2026, 11, 12, 14, 43, 15, tzinfo=UTC),
            message_id="<publish@siberguvenlik.gov.tr>",
        )
    )
    assert assignment is not None and publication is not None
    reports = summarize_report_events([assignment, publication])
    assert len(reports) == 1
    assert reports[0].phase == "published"
    assert reports[0].message_count == 2


def test_report_key_falls_back_to_ticket_then_cve():
    ticket_key = build_report_key(
        product=None, cwe=None, cve_id=None, ticket="abc", thread_root=None,
        message_id="<m>", subject="CVE ID Talebi-abc",
    )
    assert ticket_key == "ticket:abc"
    cve_key = build_report_key(
        product=None, cwe=None, cve_id="CVE-2026-1", ticket=None, thread_root=None,
        message_id="<m>", subject="x",
    )
    assert cve_key == "cve:CVE-2026-1"

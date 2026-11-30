"""Submission lifecycle tracking for CERT-TR mails.

The advisory parser keeps only mails that carry a CVE id.  The rest of the
mailbox traffic (receipts, evidence requests, rejections) is still the progress
of a submission, so each CERT-TR mail becomes a report event here and events
are grouped into one report per submission.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime

from advisory_rss.cache.models import (
    CERT_TR_PHASE_CVE_ASSIGNED,
    CERT_TR_PHASE_DUPLICATE_CNA,
    CERT_TR_PHASE_EVIDENCE_REQUESTED,
    CERT_TR_PHASE_PUBLISHED,
    CERT_TR_PHASE_RECEIVED,
    CERT_TR_PHASE_REJECTED,
    CERT_TR_PHASE_UNDER_REVIEW,
    CertTrReportEvent,
)
from advisory_rss.cert_tr.parser import (
    _extract_body,
    _extract_cves,
    _extract_cwe,
    _extract_product,
    decode_rfc2047,
    is_publication_notice,
)
from advisory_rss.cert_tr.threading import extract_message_ids

# The submission ticket is the uuid CERT-TR puts in the receipt subject.
_TICKET_RE = re.compile(
    r"CVE\s*ID\s*Talebi-([0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12})",
    re.IGNORECASE,
)
_SUBJECT_PREFIX_RE = re.compile(r"^\s*(?:(?:re|fwd|ynt|fw|aw)\s*:\s*)+", re.IGNORECASE)

# Reply text is quoted after one of these markers; classification must only see
# the new part, otherwise an older mail's CVE/evidence wording leaks forward.
_QUOTE_MARKERS = (
    re.compile(r"^\s*-{2,}\s*original message\s*-{2,}", re.IGNORECASE),
    re.compile(r"^\s*-{2,}\s*özgün ileti\s*-{2,}", re.IGNORECASE),
    re.compile(r"^\s*g[öo]nderen\s*:", re.IGNORECASE),
    re.compile(r"^\s*kimden\s*:", re.IGNORECASE),
    re.compile(r"^\s*on .{0,160} wrote\s*:", re.IGNORECASE),
)

_DEADLINE_RE = re.compile(
    r"(\d+)\s*(?:i[şs]\s*g[üu]n[üu]|i[şs]g[üu]n[üu]|business\s+days?)",
    re.IGNORECASE,
)

_REJECT_RES = (
    re.compile(r"reddedilmi[şs]tir", re.IGNORECASE),
    re.compile(r"kan[ıi]t(?:lar)?\s+bulunmad[ıi][ğg][ıi]", re.IGNORECASE),
    re.compile(r"i[şs]lem\s+yap[ıi]lmayacakt[ıi]r", re.IGNORECASE),
    re.compile(r"zafiyet\s+kodu\s+atanmamaktad[ıi]r", re.IGNORECASE),
    re.compile(r"kan[ıi]t\s+eksikli[ğg]inden", re.IGNORECASE),
)
_EVIDENCE_RES = (
    re.compile(r"ek\s+teknik\s+kan[ıi]t", re.IGNORECASE),
    re.compile(r"ek\s+kan[ıi]t", re.IGNORECASE),
    re.compile(r"i[şs]\s*g[üu]n[üu]\s+i[çc]erisinde", re.IGNORECASE),
    re.compile(r"yeniden\s+de[ğg]erlendirilebilmesi", re.IGNORECASE),
    re.compile(r"netle[şs]tir", re.IGNORECASE),
    re.compile(r"iletilmesi\s+gerekmektedir", re.IGNORECASE),
)
_DUPLICATE_RES = (
    re.compile(r"ba[şs]ka\s+bir\s+CNA", re.IGNORECASE),
    re.compile(r"birden\s+fazla\s+CNA", re.IGNORECASE),
    re.compile(r"CNA'?e\s+ba[şs]vuru", re.IGNORECASE),
)
_REVIEW_RES = (
    re.compile(r"de[ğg]erlendirme\s+s[üu]reci\s+devam", re.IGNORECASE),
    re.compile(r"de[ğg]erlendirilecektir", re.IGNORECASE),
    re.compile(r"incelenmi[şs]tir", re.IGNORECASE),
    re.compile(r"de[ğg]erlendirilmi[şs]tir", re.IGNORECASE),
)

_SUMMARY_MAX = 400


@dataclass
class CertTrReport:
    """Aggregated view of the events that belong to one submission."""

    report_key: str
    title: str
    phase: str
    product: str | None = None
    cwe: str | None = None
    cve_id: str | None = None
    deadline_at: str | None = None
    first_seen: str = ""
    last_seen: str = ""
    events: list[CertTrReportEvent] = field(default_factory=list)

    @property
    def message_count(self) -> int:
        return len(self.events)


def strip_subject_prefix(subject: str) -> str:
    return _SUBJECT_PREFIX_RE.sub("", subject or "").strip()


def strip_quoted_reply(text: str) -> str:
    """Return only the newly written part of a mail body."""
    if not text:
        return ""
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    kept: list[str] = []
    for line in lines:
        if any(marker.match(line) for marker in _QUOTE_MARKERS):
            break
        kept.append(line)
    return "\n".join(kept).strip()


def extract_ticket(text: str) -> str | None:
    match = _TICKET_RE.search(text or "")
    return match.group(1).lower() if match else None


def _add_business_days(moment: datetime, days: int) -> datetime:
    current = moment
    added = 0
    while added < days:
        current += timedelta(days=1)
        if current.weekday() < 5:
            added += 1
    return current


def extract_deadline(text: str, received_at: datetime | None) -> str | None:
    if received_at is None:
        return None
    match = _DEADLINE_RE.search(text or "")
    if not match:
        return None
    days = int(match.group(1))
    if days <= 0 or days > 60:
        return None
    return _add_business_days(received_at, days).isoformat()


def classify_phase(subject: str, text: str, *, has_cves: bool) -> str | None:
    """Map a mail's new text to a lifecycle phase (``None`` when unrelated)."""
    body = text or ""
    lower = body.lower()
    if is_publication_notice(body):
        return CERT_TR_PHASE_PUBLISHED
    if has_cves and "tahsis edilmiştir" in lower:
        return CERT_TR_PHASE_CVE_ASSIGNED
    if any(pattern.search(body) for pattern in _REJECT_RES):
        return CERT_TR_PHASE_REJECTED
    if any(pattern.search(body) for pattern in _EVIDENCE_RES):
        return CERT_TR_PHASE_EVIDENCE_REQUESTED
    if any(pattern.search(body) for pattern in _DUPLICATE_RES):
        return CERT_TR_PHASE_DUPLICATE_CNA
    # The receipt mail says "değerlendirilecektir" too, so the ticket in the
    # subject is checked before the generic review wording.
    if _TICKET_RE.search(subject or ""):
        return CERT_TR_PHASE_RECEIVED
    if any(pattern.search(body) for pattern in _REVIEW_RES):
        return CERT_TR_PHASE_UNDER_REVIEW
    if has_cves:
        return CERT_TR_PHASE_UNDER_REVIEW
    return None


def _slug(value: str) -> str:
    slug = re.sub(r"[^0-9a-zçğıöşü]+", "-", value.casefold()).strip("-")
    return slug


def build_report_key(
    *,
    product: str | None,
    cwe: str | None,
    cve_id: str | None,
    ticket: str | None,
    thread_root: str | None,
    message_id: str,
    subject: str,
) -> str:
    """Group key: product+CWE first, then ticket, CVE, thread or subject."""
    if product and cwe:
        return f"case:{_slug(product)}|{cwe.lower()}"
    if ticket:
        return f"ticket:{ticket}"
    if cve_id:
        return f"cve:{cve_id.upper()}"
    if thread_root:
        return f"thread:{thread_root.strip('<>').lower()}"
    digest = hashlib.sha1(f"{message_id}|{strip_subject_prefix(subject)}".encode()).hexdigest()
    return f"msg:{digest[:16]}"


def _event_time(msg) -> datetime | None:
    raw = str(msg.get("Date") or msg.get("X-Pm-Date") or "")
    if not raw:
        return None
    try:
        moment = parsedate_to_datetime(raw)
    except (ValueError, TypeError, AttributeError):
        return None
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _snippet(text: str) -> str:
    compact = re.sub(r"\s+", " ", text or "").strip()
    compact = re.sub(r"^(?:merhaba|hello)[,!.\s]+", "", compact, flags=re.IGNORECASE)
    if len(compact) > _SUMMARY_MAX:
        compact = compact[: _SUMMARY_MAX - 1].rstrip() + "…"
    return compact


def parse_report_event(raw_bytes: bytes) -> CertTrReportEvent | None:
    """Turn one raw CERT-TR mail into a lifecycle event (advisory-independent)."""
    try:
        msg = BytesParser(policy=policy.default).parsebytes(raw_bytes)
    except (ValueError, TypeError, AttributeError):
        return None

    subject = decode_rfc2047(str(msg.get("Subject") or "")).strip()
    sender = decode_rfc2047(str(msg.get("From") or "")).strip()
    message_id = str(msg.get("Message-Id") or msg.get("X-Pm-External-Id") or "").strip()

    plain_text, _html_raw = _extract_body(msg)
    new_text = strip_quoted_reply(plain_text)
    full_text = f"{subject}\n{plain_text}"

    # CVE ids are read from the new text only: a quoted older mail must not
    # attribute its CVE to this event.
    cves = _extract_cves(f"{subject}\n{new_text}")
    ticket = extract_ticket(subject) or extract_ticket(full_text)
    product = _extract_product(new_text) or _extract_product(full_text)
    cwe = _extract_cwe(new_text) or _extract_cwe(full_text)

    phase = classify_phase(subject, f"{subject}\n{new_text}", has_cves=bool(cves))
    if phase is None:
        return None

    event_at = _event_time(msg)
    event_at_iso = event_at.isoformat() if event_at else ""
    deadline = None
    if phase == CERT_TR_PHASE_EVIDENCE_REQUESTED:
        deadline = extract_deadline(new_text or full_text, event_at)

    references = extract_message_ids(str(msg.get("References") or ""))
    thread_root = references[0] if references else None
    if thread_root is None:
        in_reply_to = extract_message_ids(str(msg.get("In-Reply-To") or ""))
        thread_root = in_reply_to[0] if in_reply_to else None

    cve_id = cves[0].upper() if cves else None
    report_key = build_report_key(
        product=product,
        cwe=cwe,
        cve_id=cve_id,
        ticket=ticket,
        thread_root=thread_root,
        message_id=message_id,
        subject=subject,
    )
    event_key = (
        f"<{message_id.strip('<>').lower()}>"
        if message_id
        else "hash:"
        + hashlib.sha1(
            f"{subject}|{event_at_iso}|{new_text[:200]}".encode(),
        ).hexdigest()
    )

    return CertTrReportEvent(
        event_key=event_key,
        report_key=report_key,
        phase=phase,
        event_at=event_at_iso,
        subject=subject,
        summary=_snippet(new_text or subject),
        product=product,
        cwe=cwe,
        cve_id=cve_id,
        deadline_at=deadline,
        message_id=message_id,
        sender=sender,
    )


def summarize_report_events(events: list[CertTrReportEvent]) -> list[CertTrReport]:
    """Group events into reports; the newest event decides the current phase."""
    grouped: dict[str, list[CertTrReportEvent]] = {}
    for event in sorted(events, key=lambda e: (e.event_at, e.event_key)):
        grouped.setdefault(event.report_key, []).append(event)

    # CERT-TR sometimes renames the product between the allocation and the
    # publication mail.  Events that share a CVE are the same submission, so
    # fold them into the group that saw the CVE first.
    merged: dict[str, list[CertTrReportEvent]] = {}
    cve_owner: dict[str, str] = {}
    for report_key in sorted(grouped, key=lambda k: (grouped[k][0].event_at, k)):
        items = grouped[report_key]
        cve = next((e.cve_id for e in reversed(items) if e.cve_id), None)
        owner = cve_owner.get(cve) if cve else None
        if owner is not None:
            merged[owner].extend(items)
            continue
        merged[report_key] = list(items)
        if cve:
            cve_owner[cve] = report_key

    reports: list[CertTrReport] = []
    for report_key, items in merged.items():
        items.sort(key=lambda e: (e.event_at, e.event_key))
        last = items[-1]
        # A generic "still under review" reply must not undo an allocation or a
        # publication that already happened; only stronger phases can move on.
        phase = last.phase
        if phase in (CERT_TR_PHASE_RECEIVED, CERT_TR_PHASE_UNDER_REVIEW):
            seen = {event.phase for event in items}
            if CERT_TR_PHASE_PUBLISHED in seen:
                phase = CERT_TR_PHASE_PUBLISHED
            elif CERT_TR_PHASE_CVE_ASSIGNED in seen:
                phase = CERT_TR_PHASE_CVE_ASSIGNED
        cve_id = next((e.cve_id for e in reversed(items) if e.cve_id), None)
        product = next((e.product for e in reversed(items) if e.product), None)
        cwe = next((e.cwe for e in reversed(items) if e.cwe), None)
        title = strip_subject_prefix(last.subject) or report_key
        if product and cwe:
            title = f"{product} · {cwe}"
        elif product:
            title = product
        deadline = None
        if phase == CERT_TR_PHASE_EVIDENCE_REQUESTED:
            deadline = next((e.deadline_at for e in reversed(items) if e.deadline_at), None)
        reports.append(
            CertTrReport(
                report_key=report_key,
                title=title,
                phase=phase,
                product=product,
                cwe=cwe,
                cve_id=cve_id,
                deadline_at=deadline,
                first_seen=items[0].event_at,
                last_seen=last.event_at,
                events=items,
            )
        )
    reports.sort(key=lambda r: (r.last_seen, r.report_key), reverse=True)
    return reports

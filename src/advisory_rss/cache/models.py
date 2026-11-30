from __future__ import annotations

from collections.abc import Collection
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any

# CERT-TR mails are CVE *allocation* notices: a CVE ID existing does NOT mean the
# advisory is published.  These states model that distinction:
CERT_TR_STATE_ASSIGNED = "cve_assigned"  # CVE ID allocated, not published on NVD
CERT_TR_STATE_PUBLISHED = "published"  # user confirmed it is published on NVD


@dataclass
class NormalizedAdvisory:
    ghsa_id: str
    cve_id: str | None = None
    summary: str = ""
    description: str = ""
    severity: str | None = None
    package_ecosystem: str | None = None
    package_name: str | None = None
    vulnerable_version_range: str | None = None
    patched_versions: str | None = None
    affected_versions: str | None = None  # alias of vulnerable_version_range for legacy
    published_at: datetime | None = None
    updated_at: datetime | None = None
    withdrawn_at: datetime | None = None
    created_at: datetime | None = None
    state: str = "published"
    html_url: str = ""
    repository_url: str | None = None
    repository_full_name: str | None = None
    references: list[str] = field(default_factory=list)
    author_login: str | None = None
    publisher_login: str | None = None
    identifiers: list[dict[str, str]] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict, repr=False)
    # Multi-source extension
    source: str = "github"
    extra_cves: list[str] = field(default_factory=list)

    def sort_key(self) -> datetime:
        # Use updated_at > published_at > created_at > distant past
        for dt in (self.updated_at, self.published_at, self.created_at):
            if dt is not None:
                # ensure tz aware
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return dt
        return datetime(1970, 1, 1, tzinfo=UTC)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # serialize datetimes as ISO
        for k in ("published_at", "updated_at", "withdrawn_at", "created_at"):
            v = d[k]
            if isinstance(v, datetime):
                d[k] = v.isoformat()
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> NormalizedAdvisory:
        def _parse(v: str | None) -> datetime | None:
            if not v:
                return None
            try:
                # handle Z suffix
                if v.endswith("Z"):
                    v = v[:-1] + "+00:00"
                dt = datetime.fromisoformat(v)
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
                return dt
            except (ValueError, TypeError, AttributeError):
                return None

        adv = cls(
            ghsa_id=data.get("ghsa_id", ""),
            cve_id=data.get("cve_id"),
            summary=data.get("summary", ""),
            description=data.get("description", ""),
            severity=data.get("severity"),
            package_ecosystem=data.get("package_ecosystem"),
            package_name=data.get("package_name"),
            vulnerable_version_range=data.get("vulnerable_version_range"),
            patched_versions=data.get("patched_versions"),
            affected_versions=data.get("affected_versions"),
            published_at=_parse(data.get("published_at")),
            updated_at=_parse(data.get("updated_at")),
            withdrawn_at=_parse(data.get("withdrawn_at")),
            created_at=_parse(data.get("created_at")),
            state=data.get("state", "published"),
            html_url=data.get("html_url", ""),
            repository_url=data.get("repository_url"),
            repository_full_name=data.get("repository_full_name"),
            references=list(data.get("references") or []),
            author_login=data.get("author_login"),
            publisher_login=data.get("publisher_login"),
            identifiers=list(data.get("identifiers") or []),
            raw=data.get("raw") or {},
            source=data.get("source") or "github",
            extra_cves=list(data.get("extra_cves") or []),
        )
        return adv


# CERT-TR submission lifecycle. Every CERT-TR mail becomes an event; the phase
# of the newest event is the current state of that submission.
CERT_TR_PHASE_RECEIVED = "received"
CERT_TR_PHASE_UNDER_REVIEW = "under_review"
CERT_TR_PHASE_EVIDENCE_REQUESTED = "evidence_requested"
CERT_TR_PHASE_DUPLICATE_CNA = "duplicate_cna"
CERT_TR_PHASE_REJECTED = "rejected"
CERT_TR_PHASE_CVE_ASSIGNED = "cve_assigned"
CERT_TR_PHASE_PUBLISHED = "published"

CERT_TR_PHASES = (
    CERT_TR_PHASE_RECEIVED,
    CERT_TR_PHASE_UNDER_REVIEW,
    CERT_TR_PHASE_EVIDENCE_REQUESTED,
    CERT_TR_PHASE_DUPLICATE_CNA,
    CERT_TR_PHASE_REJECTED,
    CERT_TR_PHASE_CVE_ASSIGNED,
    CERT_TR_PHASE_PUBLISHED,
)

CERT_TR_PHASE_LABELS = {
    CERT_TR_PHASE_RECEIVED: "Submission received",
    CERT_TR_PHASE_UNDER_REVIEW: "Under review",
    CERT_TR_PHASE_EVIDENCE_REQUESTED: "Evidence requested",
    CERT_TR_PHASE_DUPLICATE_CNA: "Duplicate CNA",
    CERT_TR_PHASE_REJECTED: "Rejected",
    CERT_TR_PHASE_CVE_ASSIGNED: "CVE assigned",
    CERT_TR_PHASE_PUBLISHED: "Published",
}


@dataclass
class CertTrReportEvent:
    """One CERT-TR mail in the lifecycle of a submission."""

    event_key: str  # Message-ID, or a stable hash when the header is missing
    report_key: str  # Groups events that belong to the same submission
    phase: str
    event_at: str = ""  # ISO-8601 UTC
    subject: str = ""
    summary: str = ""
    product: str | None = None
    cwe: str | None = None
    cve_id: str | None = None
    deadline_at: str | None = None  # Set when evidence was requested
    message_id: str = ""
    sender: str = ""  # Not persisted; used for sender filtering


def phase_label(phase: str) -> str:
    return CERT_TR_PHASE_LABELS.get(phase, phase.replace("_", " ").title())


@dataclass
class CacheMeta:
    last_successful_sync: str | None = None  # ISO
    next_scheduled_sync: str | None = None
    advisories_count: int = 0
    rate_limited_until: str | None = None
    last_error: str | None = None
    authenticated_user: str | None = None


def is_cert_tr(adv: NormalizedAdvisory) -> bool:
    # True when the advisory came from the CERT-TR mail source.
    return (getattr(adv, "source", "github") or "github") == "cert-tr"


def effective_state(adv: NormalizedAdvisory, confirmed_ids: Collection[str] | None = None) -> str:
    # CERT-TR items are only "published" after the user confirms them in the web UI
    # (a CVE ID allocation is not a publication).  GitHub items keep their API state.
    if is_cert_tr(adv):
        if confirmed_ids and adv.ghsa_id in confirmed_ids:
            return CERT_TR_STATE_PUBLISHED
        return CERT_TR_STATE_ASSIGNED
    return adv.state

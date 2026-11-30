# Persistent cache SQLite with WAL, parameterized queries, ETag map, stale fallback

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from advisory_rss.cache.models import CacheMeta, CertTrReportEvent, NormalizedAdvisory
from advisory_rss.cert_tr.threading import is_internal_msg_id

logger = logging.getLogger(__name__)

_lock = threading.Lock()


def _connect(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    # Harden cache dir to 0700 when under project cache (mitigates clear-text at rest)
    try:
        import os

        if db_path.parent.name == "cache" or "cache" in db_path.parent.parts:
            try:
                os.chmod(db_path.parent, 0o700)
            except OSError as e:
                logger.debug("chmod cache dir failed for %s: %s", db_path.parent, e)
    except OSError:
        pass
    conn = sqlite3.connect(
        str(db_path), timeout=30.0, check_same_thread=False, isolation_level=None
    )
    # Enforce 0600 on DB file itself (CWE-312 mitigation for cached advisories)
    try:
        import os

        if db_path.exists():
            try:
                os.chmod(db_path, 0o600)
            except OSError as e:
                logger.debug("chmod db failed for %s: %s", db_path, e)
            # Also harden WAL/SHM if present
            for suffix in ("-wal", "-shm"):
                wal = Path(str(db_path) + suffix)
                if wal.exists():
                    try:
                        os.chmod(wal, 0o600)
                    except OSError as e:
                        logger.debug("chmod wal failed for %s: %s", wal, e)
    except OSError:
        pass
    # Safety pragmas
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA temp_store=MEMORY;")
    except sqlite3.Error:
        pass
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories(
    ghsa_id TEXT PRIMARY KEY,
    raw_json TEXT NOT NULL,
    normalized_json TEXT NOT NULL,
    updated_at TEXT,
    state TEXT,
    html_url TEXT,
    author_login TEXT,
    source TEXT DEFAULT 'github'
);
CREATE TABLE IF NOT EXISTS meta(
    key TEXT PRIMARY KEY,
    value TEXT
);
CREATE TABLE IF NOT EXISTS etags(
    url TEXT PRIMARY KEY,
    etag TEXT,
    updated_at TEXT
);
CREATE TABLE IF NOT EXISTS cert_tr_publications(
    ghsa_id TEXT PRIMARY KEY,
    confirmed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cert_tr_unconfirmed(
    ghsa_id TEXT PRIMARY KEY,
    unconfirmed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS cert_tr_report_events(
    event_key TEXT PRIMARY KEY,
    report_key TEXT NOT NULL,
    message_id TEXT,
    phase TEXT NOT NULL,
    subject TEXT,
    summary TEXT,
    product TEXT,
    cwe TEXT,
    cve_id TEXT,
    event_at TEXT,
    deadline_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_cert_tr_report_events_report
    ON cert_tr_report_events(report_key, event_at);
"""


class CacheStore:
    def __init__(self, db_path: str | Path):
        self.db_path = Path(db_path)
        self._conn = _connect(self.db_path)
        self._init_schema()

    def _init_schema(self) -> None:
        logger.debug("init schema db=%s", self.db_path)
        try:
            self._conn.executescript(SCHEMA)
            # Lightweight migrations for existing DBs (idempotent)
            try:
                cols = {
                    r[1] for r in self._conn.execute("PRAGMA table_info(advisories)").fetchall()
                }
                if "source" not in cols:
                    self._conn.execute(
                        "ALTER TABLE advisories ADD COLUMN source TEXT DEFAULT 'github'"
                    )
                    logger.info("Migrated advisories: added source column")
                # Backfill normalized_json missing source field
                try:
                    cur = self._conn.execute("SELECT ghsa_id, normalized_json FROM advisories")
                    for ghsa_id, nj in cur.fetchall():
                        try:
                            d = json.loads(nj)
                            if "source" not in d:
                                d["source"] = "github"
                                new_nj = json.dumps(d, ensure_ascii=False)
                                self._conn.execute(
                                    "UPDATE advisories SET normalized_json=?, source=? WHERE ghsa_id=?",
                                    (new_nj, "github", ghsa_id),
                                )
                        except (json.JSONDecodeError, ValueError, TypeError, sqlite3.Error) as ee:
                            logger.debug("migration backfill skipped %s: %s", ghsa_id, ee)
                except sqlite3.Error as ee:
                    logger.debug("backfill query failed: %s", ee)
                # Cleanup legacy false positives: non-CVE CERT-TR entries (hash-based IDs)
                try:
                    cur = self._conn.execute(
                        "DELETE FROM advisories WHERE ghsa_id LIKE 'CERT-TR-MSG-%'"
                    )
                    if cur.rowcount and cur.rowcount > 0:
                        logger.info("Cleaned up %d legacy CERT-TR non-CVE advisories", cur.rowcount)
                except sqlite3.Error as ce:
                    logger.debug("Cleanup legacy advisories failed: %s", ce)
                try:
                    cur = self._conn.execute(
                        "SELECT ghsa_id, raw_json, normalized_json FROM advisories "
                        "WHERE source='cert-tr'"
                    )

                    def _clean_raw(raw: Any) -> bool:
                        """Strip bogus keys from a CERT-TR raw dict. Returns True if changed."""
                        if not isinstance(raw, dict):
                            return False
                        changed = False
                        if "reference_no" in raw:
                            raw.pop("reference_no", None)
                            changed = True
                        refs = raw.get("references")
                        if isinstance(refs, list):
                            keep = [r for r in refs if not is_internal_msg_id(str(r))]
                            if len(keep) != len(refs):
                                raw["references"] = keep
                                changed = True
                        return changed

                    cleaned = 0
                    for ghsa_id, rj, nj in cur.fetchall():
                        try:
                            raw = json.loads(rj)
                        except (json.JSONDecodeError, ValueError, TypeError):
                            raw = None
                        try:
                            norm = json.loads(nj)
                        except (json.JSONDecodeError, ValueError, TypeError):
                            norm = None
                        changed = False
                        if raw is not None and _clean_raw(raw):
                            changed = True
                        if isinstance(norm, dict):
                            inner = norm.get("raw")
                            if isinstance(inner, dict) and _clean_raw(inner):
                                changed = True
                        if not changed:
                            continue
                        params: list[Any] = []
                        if raw is not None:
                            params.append(json.dumps(raw, ensure_ascii=False))
                        else:
                            params.append(rj)
                        if norm is not None:
                            params.append(json.dumps(norm, ensure_ascii=False))
                        else:
                            params.append(nj)
                        params.append(ghsa_id)
                        self._conn.execute(
                            "UPDATE advisories SET raw_json=?, normalized_json=? WHERE ghsa_id=?",
                            tuple(params),
                        )
                        cleaned += 1
                    if cleaned:
                        logger.info("Cleaned up bogus CERT-TR mail metadata in %d rows", cleaned)
                except sqlite3.Error as ce:
                    logger.debug("Cleanup CERT-TR mail metadata failed: %s", ce)
            except sqlite3.Error as me:
                logger.warning("Migration check failed: %s", me)
            logger.debug("cache schema ready db=%s", self.db_path)
        except sqlite3.Error:
            logger.exception("Cache schema init failed")

    def upsert_advisories(self, advisories: list[NormalizedAdvisory]) -> int:
        """Upsert list; returns count. Uses parameterized queries."""
        if not advisories:
            logger.debug("upsert_advisories empty - no-op")
            return 0
        logger.info("upsert_advisories start count=%d", len(advisories))
        count = 0
        with _lock:
            try:
                cur = self._conn.cursor()
                cur.execute("BEGIN IMMEDIATE")
                for adv in advisories:
                    try:
                        normalized_json = json.dumps(adv.to_dict(), ensure_ascii=False)
                        raw_json = json.dumps(adv.raw or {}, ensure_ascii=False)
                        updated_iso = adv.updated_at.isoformat() if adv.updated_at else None
                        cur.execute(
                            """
                            INSERT INTO advisories(ghsa_id, raw_json, normalized_json, updated_at, state, html_url, author_login, source)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(ghsa_id) DO UPDATE SET
                                raw_json=excluded.raw_json,
                                normalized_json=excluded.normalized_json,
                                updated_at=excluded.updated_at,
                                state=excluded.state,
                                html_url=excluded.html_url,
                                author_login=excluded.author_login,
                                source=excluded.source
                            """,
                            (
                                adv.ghsa_id,
                                raw_json,
                                normalized_json,
                                updated_iso,
                                adv.state,
                                adv.html_url,
                                adv.author_login,
                                getattr(adv, "source", "github") or "github",
                            ),
                        )
                        count += 1
                    except (sqlite3.Error, ValueError, TypeError, OSError) as e:
                        logger.warning("Failed to upsert %s: %s", adv.ghsa_id, e)
                cur.execute("COMMIT")
                logger.info("upsert_advisories committed count=%d", count)
            except sqlite3.Error:
                logger.exception("Cache upsert transaction failed")
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
        return count

    def load_all(self) -> list[NormalizedAdvisory]:
        with _lock:
            try:
                cur = self._conn.execute("SELECT normalized_json FROM advisories")
                rows = cur.fetchall()
                out: list[NormalizedAdvisory] = []
                for (j,) in rows:
                    try:
                        data = json.loads(j)
                        out.append(NormalizedAdvisory.from_dict(data))
                    except (json.JSONDecodeError, ValueError, TypeError) as e:
                        logger.warning("Corrupt cache row skipped: %s", e)
                logger.debug("load_all fetched %d rows -> %d advisories", len(rows), len(out))
                return out
            except sqlite3.Error:
                logger.exception("Cache load failed")
                return []

    def load_sorted(self, limit: int | None = None) -> list[NormalizedAdvisory]:
        # load_all already locks; sort outside lock
        all_adv = self.load_all()
        # sort updated_at DESC
        all_adv.sort(key=lambda a: a.sort_key(), reverse=True)
        logger.debug(
            "load_sorted total=%d limit=%s -> %d",
            len(all_adv),
            limit,
            len(all_adv[:limit] if limit is not None else all_adv),
        )
        if limit is not None:
            return all_adv[:limit]
        return all_adv

    def count(self) -> int:
        with _lock:
            try:
                cur = self._conn.execute("SELECT COUNT(*) FROM advisories")
                return int(cur.fetchone()[0])
            except sqlite3.Error:
                return 0

    def clear(self) -> None:
        """Drop cached advisories and ETags.

        User state is intentionally preserved: meta (UI CSRF secret,
        authenticated_user, sync timestamps) and CERT-TR publication
        confirmations are not cache data and must survive a re-fetch.
        """
        logger.info("cache clear initiated")
        with _lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                self._conn.execute("DELETE FROM advisories")
                self._conn.execute("DELETE FROM etags")
                self._conn.execute("DELETE FROM cert_tr_report_events")
                self._conn.execute("COMMIT")
                logger.info("cache cleared")
            except sqlite3.Error:
                logger.exception("Cache clear failed")
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass

    # --- meta ---
    def get_meta(self, key: str) -> str | None:
        with _lock:
            try:
                cur = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,))
                row = cur.fetchone()
                return row[0] if row else None
            except sqlite3.Error:
                return None

    def set_meta(self, key: str, value: str | None) -> None:
        with _lock:
            try:
                if value is None:
                    self._conn.execute("DELETE FROM meta WHERE key=?", (key,))
                else:
                    self._conn.execute(
                        "INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (key, value),
                    )
            except sqlite3.Error as e:
                logger.warning("set_meta failed %s: %s", key, e)

    def get_cache_meta(self) -> CacheMeta:
        return CacheMeta(
            last_successful_sync=self.get_meta("last_successful_sync"),
            next_scheduled_sync=self.get_meta("next_scheduled_sync"),
            advisories_count=self.count(),
            rate_limited_until=self.get_meta("rate_limited_until"),
            last_error=self.get_meta("last_error"),
            authenticated_user=self.get_meta("authenticated_user"),
        )

    def set_cache_meta(self, meta: CacheMeta) -> None:
        self.set_meta("last_successful_sync", meta.last_successful_sync)
        self.set_meta("next_scheduled_sync", meta.next_scheduled_sync)
        self.set_meta("rate_limited_until", meta.rate_limited_until)
        self.set_meta("last_error", meta.last_error)
        self.set_meta("authenticated_user", meta.authenticated_user)

    # --- etags ---
    def get_etag(self, url: str) -> str | None:
        with _lock:
            try:
                cur = self._conn.execute("SELECT etag FROM etags WHERE url=?", (url,))
                row = cur.fetchone()
                return row[0] if row else None
            except sqlite3.Error:
                return None

    def set_etag(self, url: str, etag: str | None) -> None:
        with _lock:
            try:
                if etag is None:
                    self._conn.execute("DELETE FROM etags WHERE url=?", (url,))
                    logger.debug("etag deleted url=%s", url[:120])
                else:
                    now = datetime.now(UTC).isoformat()
                    self._conn.execute(
                        "INSERT INTO etags(url, etag, updated_at) VALUES (?, ?, ?) ON CONFLICT(url) DO UPDATE SET etag=excluded.etag, updated_at=excluded.updated_at",
                        (url, etag, now),
                    )
                    logger.debug("etag set url=%s etag=%s", url[:120], etag[:80])
            except sqlite3.Error as e:
                logger.warning("set_etag failed: %s", e)

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass

    # CERT-TR publication confirmations
    # A CERT-TR mail only means "a CVE ID was allocated".  The user confirms in
    # the web UI that the advisory is actually published on NVD. Until then the
    # item must not be presented as published and must not link to NVD.
    def confirm_publication(self, ghsa_id: str) -> str:
        now = datetime.now(UTC).isoformat()
        with _lock:
            try:
                # An explicit confirmation overrides an earlier manual opt-out.
                self._conn.execute("DELETE FROM cert_tr_unconfirmed WHERE ghsa_id=?", (ghsa_id,))
                self._conn.execute(
                    "INSERT INTO cert_tr_publications(ghsa_id, confirmed_at) VALUES (?, ?) "
                    "ON CONFLICT(ghsa_id) DO UPDATE SET confirmed_at=excluded.confirmed_at",
                    (ghsa_id, now),
                )
                logger.info("CERT-TR publication confirmed ghsa_id=%s", ghsa_id)
            except sqlite3.Error as e:
                logger.warning("confirm_publication failed %s: %s", ghsa_id, e)
                raise
        return now

    def auto_confirm_publication(self, ghsa_id: str) -> bool:
        """Confirm from an official publication mail unless the user opted out.

        Returns True only when a new confirmation row was inserted (idempotent).
        """
        now = datetime.now(UTC).isoformat()
        with _lock:
            try:
                if self._is_manually_unconfirmed(ghsa_id):
                    logger.debug("auto-confirm skipped - manually unconfirmed ghsa_id=%s", ghsa_id)
                    return False
                cur = self._conn.execute("SELECT 1 FROM cert_tr_publications WHERE ghsa_id=?", (ghsa_id,))
                if cur.fetchone() is not None:
                    return False
                self._conn.execute(
                    "INSERT INTO cert_tr_publications(ghsa_id, confirmed_at) VALUES (?, ?)",
                    (ghsa_id, now),
                )
                return True
            except sqlite3.Error as e:
                logger.warning("auto_confirm_publication failed %s: %s", ghsa_id, e)
                raise

    def _is_manually_unconfirmed(self, ghsa_id: str) -> bool:
        """Caller must hold ``_lock``."""
        cur = self._conn.execute("SELECT 1 FROM cert_tr_unconfirmed WHERE ghsa_id=?", (ghsa_id,))
        return cur.fetchone() is not None

    def unconfirm_publication(self, ghsa_id: str) -> bool:
        now = datetime.now(UTC).isoformat()
        with _lock:
            try:
                # Remember the decision so auto-confirm does not undo it on the
                # next sync while the publication mail is still in the mailbox.
                self._conn.execute(
                    "INSERT INTO cert_tr_unconfirmed(ghsa_id, unconfirmed_at) VALUES (?, ?) "
                    "ON CONFLICT(ghsa_id) DO UPDATE SET unconfirmed_at=excluded.unconfirmed_at",
                    (ghsa_id, now),
                )
                cur = self._conn.execute(
                    "DELETE FROM cert_tr_publications WHERE ghsa_id=?", (ghsa_id,)
                )
                logger.info("CERT-TR publication unconfirmed ghsa_id=%s", ghsa_id)
                return cur.rowcount > 0
            except sqlite3.Error as e:
                logger.warning("unconfirm_publication failed %s: %s", ghsa_id, e)
                raise

    def is_publication_confirmed(self, ghsa_id: str) -> bool:
        with _lock:
            try:
                cur = self._conn.execute(
                    "SELECT 1 FROM cert_tr_publications WHERE ghsa_id=?", (ghsa_id,)
                )
                return cur.fetchone() is not None
            except sqlite3.Error:
                return False

    def load_confirmations(self) -> dict[str, str]:
        with _lock:
            try:
                cur = self._conn.execute("SELECT ghsa_id, confirmed_at FROM cert_tr_publications")
                return {row[0]: row[1] for row in cur.fetchall()}
            except sqlite3.Error:
                return {}

    def load_confirmed_ids(self) -> set[str]:
        return set(self.load_confirmations().keys())

    # --- CERT-TR submission events ---
    def upsert_report_events(self, events: list[CertTrReportEvent]) -> int:
        """Insert report events; returns the number of newly inserted rows."""
        if not events:
            return 0
        inserted = 0
        with _lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                for event in events:
                    exists = self._conn.execute(
                        "SELECT 1 FROM cert_tr_report_events WHERE event_key=?",
                        (event.event_key,),
                    ).fetchone()
                    self._conn.execute(
                        """
                        INSERT INTO cert_tr_report_events(
                            event_key, report_key, message_id, phase, subject,
                            summary, product, cwe, cve_id, event_at, deadline_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(event_key) DO UPDATE SET
                            report_key=excluded.report_key,
                            message_id=excluded.message_id,
                            phase=excluded.phase,
                            subject=excluded.subject,
                            summary=excluded.summary,
                            product=excluded.product,
                            cwe=excluded.cwe,
                            cve_id=excluded.cve_id,
                            event_at=excluded.event_at,
                            deadline_at=excluded.deadline_at
                        """,
                        (
                            event.event_key,
                            event.report_key,
                            event.message_id,
                            event.phase,
                            event.subject,
                            event.summary,
                            event.product,
                            event.cwe,
                            event.cve_id,
                            event.event_at,
                            event.deadline_at,
                        ),
                    )
                    if exists is None:
                        inserted += 1
                self._conn.execute("COMMIT")
                logger.info(
                    "upsert_report_events committed events=%d new=%d", len(events), inserted
                )
            except sqlite3.Error:
                logger.exception("Report event upsert failed")
                try:
                    self._conn.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                return 0
        return inserted

    def load_report_events(self, report_key: str | None = None) -> list[CertTrReportEvent]:
        """Load report events in chronological order (all reports when key is None)."""
        query = (
            "SELECT event_key, report_key, message_id, phase, subject, summary, "
            "product, cwe, cve_id, event_at, deadline_at FROM cert_tr_report_events"
        )
        params: tuple[str, ...] = ()
        if report_key is not None:
            query += " WHERE report_key=?"
            params = (report_key,)
        query += " ORDER BY event_at ASC, rowid ASC"
        with _lock:
            try:
                rows = self._conn.execute(query, params).fetchall()
            except sqlite3.Error:
                logger.exception("Report event load failed")
                return []
        return [
            CertTrReportEvent(
                event_key=row[0],
                report_key=row[1],
                message_id=row[2] or "",
                phase=row[3],
                subject=row[4] or "",
                summary=row[5] or "",
                product=row[6],
                cwe=row[7],
                cve_id=row[8],
                event_at=row[9] or "",
                deadline_at=row[10],
            )
            for row in rows
        ]

    def count_reports(self) -> int:
        with _lock:
            try:
                cur = self._conn.execute(
                    "SELECT COUNT(DISTINCT report_key) FROM cert_tr_report_events"
                )
                return int(cur.fetchone()[0])
            except sqlite3.Error:
                return 0

    # Helpers for status
    def mark_success(self, user: str | None = None) -> None:
        now = datetime.now(UTC).isoformat()
        self.set_meta("last_successful_sync", now)
        self.set_meta("last_error", None)
        self.set_meta("rate_limited_until", None)
        if user:
            self.set_meta("authenticated_user", user)
        self.set_meta("advisories_count", str(self.count()))
        logger.info("cache mark_success user=%s time=%s", user or "unknown", now)

    def mark_error(self, err: str) -> None:
        # truncate error
        self.set_meta("last_error", err[:500])
        logger.warning("cache mark_error: %s", err[:200])

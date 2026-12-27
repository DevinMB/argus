"""Lockfile vulnerability auditing via OSV (api.osv.dev).

GitHub Dependabot alerts miss ecosystems or advisories that are unreviewed or
unlisted in GHSA (for example RustSec advisories on compiled Rust binaries,
which container-image Trivy scans also cannot see once stripped).

LockAuditor parses lockfiles straight from each watched repo's git tree
(Cargo.lock, package-lock.json, go.sum, pinned requirements.txt) and queries
OSV's public unauthenticated batch API, sending only third-party package names
and versions. Only complete scans are cached by lockfile blob SHA (for 6 hours);
failed or incomplete scans keep any matched advisories and retry on the next poll.
"""

from __future__ import annotations

import json
import logging
import re
import time
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import httpx

log = logging.getLogger("argus.lockaudit")

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
RESCAN_EVERY = 6 * 3600
VULN_CACHE_TTL = 24 * 3600
MAX_LOCKFILE_BYTES = 2_000_000
MAX_PACKAGES_PER_FILE = 2000
BATCH_SIZE = 500
MAX_PAGES = 10

_REQ_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9._+-]+)")
_SEV_MAP = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MODERATE": "medium",
    "MEDIUM": "medium",
    "LOW": "low",
}
_SAFE_VID = re.compile(r"^[A-Za-z0-9._-]{3,80}$")
_PEP503 = re.compile(r"[-_.]+")
_VER_RE = re.compile(r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(.*)$")
_PRE_TOKEN = re.compile(r"(\d+|[A-Za-z]+)")
_PRE_ALIAS = {"a": "alpha", "b": "beta", "c": "rc", "pre": "rc", "preview": "rc"}


def _norm_pkg(eco: str, name: str) -> str:
    n = name.strip()
    el = eco.strip().lower()
    if el == "pypi":
        return _PEP503.sub("-", n).lower()
    if el == "crates.io":
        return n.replace("_", "-").lower()
    if el == "go":
        return n
    return n.lower()


def _ver_key(
    ver: str,
) -> tuple[int, tuple[int, ...], int, tuple[tuple[int, int | str], ...]] | None:
    """Comparable sort key for ecosystem versions (PEP 440, semver, Go, Cargo).
    Returns None if `ver` does not start with a recognizable numeric version."""
    s = ver.strip()
    if not s:
        return None
    if len(s) > 1 and s[0] in ("v", "V") and s[1].isdigit():
        s = s[1:]
    s = s.split("+", 1)[0]
    m = _VER_RE.match(s)
    if not m:
        return None
    epoch = int(m.group(1) or 0)
    nums = [int(p) for p in m.group(2).split(".")]
    while len(nums) > 1 and nums[-1] == 0:
        nums.pop()
    rest = m.group(3).strip()
    if not rest:
        return (epoch, tuple(nums), 0, ())
    low = rest.lower().lstrip(".-_")
    if low.startswith("dev"):
        parts = _PRE_TOKEN.findall(low)
        return (epoch, tuple(nums), -2,
                tuple((0, int(t)) if t.isdigit() else (1, t) for t in parts))
    if low.startswith("post"):
        parts = _PRE_TOKEN.findall(low)
        return (epoch, tuple(nums), 1,
                tuple((0, int(t)) if t.isdigit() else (1, t) for t in parts))
    # Pre-release (alpha, beta, rc, -0, etc.): sorts before the final release (phase -1).
    parts = _PRE_TOKEN.findall(low)
    key_parts: list[tuple[int, int | str]] = []
    for t in parts:
        if t.isdigit():
            key_parts.append((0, int(t)))
        else:
            key_parts.append((1, _PRE_ALIAS.get(t, t)))
    return (epoch, tuple(nums), -1, tuple(key_parts))


def _fixed_in(raw: dict, eco: str, pkg: str, ver: str) -> str | None:
    """Lowest fixed version strictly greater than `ver` for matching (eco, pkg)
    entries in OSV `affected`, or None when no fix exists for this branch."""
    cur_key = _ver_key(ver)
    if cur_key is None:
        return None
    target_eco = eco.strip().lower()
    target_pkg = _norm_pkg(eco, pkg)
    candidates: list[tuple[tuple, str]] = []
    for affected in raw.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        p = affected.get("package") or {}
        if not isinstance(p, dict):
            continue
        entry_eco = str(p.get("ecosystem") or "").strip()
        entry_name = str(p.get("name") or "").strip()
        if not entry_name:
            continue
        if target_eco and entry_eco.lower() != target_eco:
            continue
        if _norm_pkg(entry_eco or eco, entry_name) != target_pkg:
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            if str(rng.get("type") or "").upper() == "GIT":
                continue
            for ev in rng.get("events") or []:
                if not isinstance(ev, dict):
                    continue
                fixed = ev.get("fixed")
                if not isinstance(fixed, str) or not fixed.strip():
                    continue
                fkey = _ver_key(fixed)
                if fkey is not None and fkey > cur_key:
                    candidates.append((fkey, fixed.strip()))
    if not candidates:
        return None
    return min(candidates, key=lambda x: x[0])[1]


@dataclass
class ParseOutcome:
    packages: list[tuple[str, str]]
    problem: str = ""  # non-empty when malformed, oversized or truncated


@dataclass
class ScanResult:
    status: str  # "none", "ok", "incomplete", "failed"
    alerts: list[dict] = field(default_factory=list)
    error: str = ""

    def summary(self) -> dict:
        return {"status": self.status, "error": self.error}


def _ts(iso: str | None) -> float | None:
    if not iso:
        return None
    try:
        return datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _parse_cargo_lock(text: str) -> ParseOutcome:
    if len(text.encode("utf-8", errors="ignore")) > MAX_LOCKFILE_BYTES:
        return ParseOutcome([], "exceeds size limit")
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return ParseOutcome([], "malformed TOML")
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    truncated = False
    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        source = str(pkg.get("source") or "")
        # Skip local workspace crates (no registry source).
        if not source.startswith("registry+"):
            continue
        name, ver = str(pkg.get("name") or "").strip(), str(pkg.get("version") or "").strip()
        if name and ver and (name, ver) not in seen:
            if len(out) >= MAX_PACKAGES_PER_FILE:
                truncated = True
                break
            seen.add((name, ver))
            out.append((name, ver))
    return ParseOutcome(out, "truncated at package limit" if truncated else "")


def _parse_package_lock(text: str) -> ParseOutcome:
    if len(text.encode("utf-8", errors="ignore")) > MAX_LOCKFILE_BYTES:
        return ParseOutcome([], "exceeds size limit")
    try:
        doc = json.loads(text)
    except ValueError:
        return ParseOutcome([], "malformed JSON")
    if not isinstance(doc, dict):
        return ParseOutcome([], "malformed JSON")
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    truncated = False

    def add(name: str, ver: str) -> None:
        nonlocal truncated
        if not name or not ver or (name, ver) in seen:
            return
        if len(out) >= MAX_PACKAGES_PER_FILE:
            truncated = True
            return
        seen.add((name, ver))
        out.append((name, ver))

    packages = doc.get("packages")
    if isinstance(packages, dict):
        for path, meta in packages.items():
            # Only third-party node_modules entries; skip root, local workspaces
            # (no node_modules/ in path), symlinked workspaces (link: true) and file: deps.
            if not path or "node_modules/" not in path or not isinstance(meta, dict):
                continue
            if meta.get("link") or str(meta.get("resolved") or "").startswith("file:"):
                continue
            ver = str(meta.get("version") or "").strip()
            if ver.startswith("file:"):
                continue
            name = str(meta.get("name") or "").strip() or path.rsplit("node_modules/", 1)[-1]
            add(name, ver)
    else:
        def walk(deps: Any) -> None:
            if not isinstance(deps, dict):
                return
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                ver = str(meta.get("version") or "").strip()
                if not ver.startswith("file:") and not str(
                        meta.get("resolved") or "").startswith("file:"):
                    add(str(name).strip(), ver)
                walk(meta.get("dependencies"))

        walk(doc.get("dependencies"))
    return ParseOutcome(out, "truncated at package limit" if truncated else "")


def _parse_go_sum(text: str) -> ParseOutcome:
    if len(text.encode("utf-8", errors="ignore")) > MAX_LOCKFILE_BYTES:
        return ParseOutcome([], "exceeds size limit")
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    truncated = False
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[1].endswith("/go.mod"):
            continue
        mod = parts[0].strip()
        ver = parts[1].strip().removeprefix("v")
        if mod and ver and (mod, ver) not in seen:
            if len(out) >= MAX_PACKAGES_PER_FILE:
                truncated = True
                break
            seen.add((mod, ver))
            out.append((mod, ver))
    return ParseOutcome(out, "truncated at package limit" if truncated else "")


def _parse_requirements(text: str) -> ParseOutcome:
    if len(text.encode("utf-8", errors="ignore")) > MAX_LOCKFILE_BYTES:
        return ParseOutcome([], "exceeds size limit")
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    truncated = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = _REQ_PIN.match(line)
        if m:
            pair = (m.group(1), m.group(2))
            if pair not in seen:
                if len(out) >= MAX_PACKAGES_PER_FILE:
                    truncated = True
                    break
                seen.add(pair)
                out.append(pair)
    return ParseOutcome(out, "truncated at package limit" if truncated else "")


def parse_cargo_lock(text: str) -> list[tuple[str, str]]:
    return _parse_cargo_lock(text).packages


def parse_package_lock(text: str) -> list[tuple[str, str]]:
    return _parse_package_lock(text).packages


def parse_go_sum(text: str) -> list[tuple[str, str]]:
    return _parse_go_sum(text).packages


def parse_requirements(text: str) -> list[tuple[str, str]]:
    return _parse_requirements(text).packages


LOCKFILES: dict[str, tuple[str, Callable[[str], ParseOutcome]]] = {
    "Cargo.lock": ("crates.io", _parse_cargo_lock),
    "package-lock.json": ("npm", _parse_package_lock),
    "go.sum": ("Go", _parse_go_sum),
    "requirements.txt": ("PyPI", _parse_requirements),
}


def is_informational(raw: dict) -> bool:
    """True when every affected entry is informational only (for example RustSec
    unmaintained or notice advisories, rather than a security vulnerability)."""
    affected = raw.get("affected") or []
    if not affected:
        return False
    infos = [(a.get("database_specific") or {}).get("informational")
             for a in affected if isinstance(a, dict)]
    return bool(infos) and all(bool(x) for x in infos)


def _score_band(score: float | None) -> str:
    if score is None:
        return ""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


def _severity(raw: dict, cve: str, score_lookup: Callable[[str], float | None]) -> str:
    if cve:
        band = _score_band(score_lookup(cve))
        if band:
            return band
    db_sev = (raw.get("database_specific") or {}).get("severity")
    if isinstance(db_sev, str):
        mapped = _SEV_MAP.get(db_sev.strip().upper())
        if mapped:
            return mapped
    for a in raw.get("affected") or []:
        if not isinstance(a, dict):
            continue
        asev = (a.get("database_specific") or {}).get("severity")
        if isinstance(asev, str):
            mapped = _SEV_MAP.get(asev.strip().upper())
            if mapped:
                return mapped
    return "unrated"


def _advisory_url(raw: dict, vid: str) -> str:
    for ref in raw.get("references") or []:
        url = str((ref or {}).get("url") or "")
        if url.startswith("https://rustsec.org/advisories/"):
            return url
    return f"https://osv.dev/vulnerability/{vid}"


def _fallback_alert(vid: str, pkg: str, lockfile: str) -> dict:
    """Fallback unrated alert when OSV detail lookup fails, so a matched
    advisory is never silently dropped."""
    return {
        "id": vid,
        "ghsa": vid if vid.startswith("GHSA-") else "",
        "severity": "unrated",
        "package": pkg,
        "summary": f"{vid} (advisory details unavailable)",
        "cve": vid if vid.startswith("CVE-") else "",
        "fixed_in": None,
        "created_at": None,
        "url": f"https://osv.dev/vulnerability/{vid}",
        "source": "lockfile",
        "lockfile": lockfile,
    }


def to_alert(raw: dict, pkg: str, lockfile: str,
             score_lookup: Callable[[str], float | None] = lambda _: None,
             eco: str = "", ver: str = "") -> dict | None:
    """Convert an OSV vulnerability record to Argus's alert shape, or None if
    it is informational only (unmaintained/notice)."""
    vid = str(raw.get("id") or "").strip()
    if not vid or not _SAFE_VID.match(vid) or is_informational(raw):
        return None
    aliases = [str(a) for a in (raw.get("aliases") or []) if isinstance(a, str)]
    cve = vid if vid.startswith("CVE-") else next((a for a in aliases if a.startswith("CVE-")), "")
    ghsa = (vid if vid.startswith("GHSA-")
            else next((a for a in aliases if a.startswith("GHSA-")), ""))
    return {
        "id": vid,
        "ghsa": ghsa,
        "severity": _severity(raw, cve, score_lookup),
        "package": pkg,
        "summary": str(raw.get("summary") or vid)[:240],
        "cve": cve,
        "fixed_in": _fixed_in(raw, eco, pkg, ver),
        "created_at": _ts(raw.get("published") or raw.get("modified")),
        "url": _advisory_url(raw, vid),
        "source": "lockfile",
        "lockfile": lockfile,
    }


def merge_alerts(gh_alerts: list[dict] | None, lock_alerts: list[dict]) -> list[dict] | None:
    """Merge lockfile advisories into GitHub Dependabot alerts without duplicates."""
    if gh_alerts is None and not lock_alerts:
        return None
    base = list(gh_alerts or [])
    seen_cves = {a["cve"] for a in base if a.get("cve")}
    seen_ghsas = {g for a in base for g in (a.get("ghsa"), a.get("id"))
                  if g and g.startswith("GHSA-")}
    seen_urls = {a["url"] for a in base if a.get("url")}
    seen_keys = {(a.get("package", "").lower(), a.get("id", "")) for a in base if a.get("id")}
    for a in lock_alerts:
        if a.get("cve") and a["cve"] in seen_cves:
            continue
        ghsa = a.get("ghsa") or (a.get("id") if str(a.get("id", "")).startswith("GHSA-") else "")
        if ghsa and (ghsa in seen_ghsas or any(ghsa in u for u in seen_urls)):
            continue
        key = (a["package"].lower(), a["id"])
        if key in seen_keys:
            continue
        seen_keys.add(key)
        if a.get("cve"):
            seen_cves.add(a["cve"])
        if ghsa:
            seen_ghsas.add(ghsa)
        base.append(a)
    return base


class LockAuditor:
    """Scans parsed lockfiles against OSV and caches complete results per repo/blob SHA."""

    def __init__(self, client: httpx.AsyncClient, clock: Callable[[], float] = time.time,
                 score_lookup: Callable[[str], float | None] = lambda _: None) -> None:
        self.client = client
        self.clock = clock
        self.score_lookup = score_lookup
        # Only complete ("ok") scans are stored here so failed/incomplete scans retry.
        self.scan_cache: dict[str, tuple[tuple[tuple[str, str], ...], float, list[dict]]] = {}
        self.vuln_cache: dict[str, tuple[float, dict]] = {}
        self.error = ""

    def cached_alerts(self, repo_key: str) -> list[dict]:
        """Re-apply latest CVE scores to cached lockfile alerts for a repo."""
        hit = self.scan_cache.get(repo_key)
        if not hit:
            return []
        out = []
        for a in hit[2]:
            if a.get("cve") and a.get("severity") == "unrated":
                band = _score_band(self.score_lookup(a["cve"]))
                if band:
                    a = {**a, "severity": band}
            out.append(a)
        return out

    def needs_scan(self, repo_key: str, shas: tuple[tuple[str, str], ...]) -> bool:
        if not shas:
            self.scan_cache.pop(repo_key, None)
            return False
        hit = self.scan_cache.get(repo_key)
        if hit is None:
            return True
        prev_shas, checked_at, _ = hit
        return prev_shas != shas or (self.clock() - checked_at) >= RESCAN_EVERY

    async def scan(self, repo_key: str, shas: tuple[tuple[str, str], ...],
                   files: dict[str, str | None]) -> ScanResult:
        """Scan lockfile contents for a repo, returning ScanResult(status, alerts, error)."""
        if not shas:
            self.scan_cache.pop(repo_key, None)
            return ScanResult("none")
        if not self.needs_scan(repo_key, shas):
            return ScanResult("ok", self.cached_alerts(repo_key))

        problems: list[str] = []
        queries: list[tuple[str, str, str, str]] = []  # (lockfile, ecosystem, pkg, ver)
        parsed_any = False
        for path, _ in shas:
            base = path.rsplit("/", 1)[-1]
            spec = LOCKFILES.get(base)
            if not spec:
                continue
            text = files.get(path)
            if text is None:
                problems.append(f"{path}: could not be read")
                continue
            eco, parser = spec
            outcome = parser(text)
            if outcome.problem:
                problems.append(f"{path}: {outcome.problem}")
            if not outcome.problem or outcome.packages:
                parsed_any = True
            for name, ver in outcome.packages:
                queries.append((path, eco, name, ver))

        if not queries:
            if problems:
                status = "failed" if not parsed_any else "incomplete"
                return ScanResult(status, self.cached_alerts(repo_key), "; ".join(problems))
            self.scan_cache[repo_key] = (shas, self.clock(), [])
            return ScanResult("ok", [])

        matched: list[tuple[str, str, str, str, str]] = []  # (vid, eco, pkg, ver, lockfile)
        batch_ok = 0
        pending = [(path, eco, name, ver, "") for path, eco, name, ver in queries]
        pages = 0
        while pending:
            pages += 1
            if pages > MAX_PAGES:
                problems.append("OSV pagination exceeded limit")
                break
            next_pending: list[tuple[str, str, str, str, str]] = []
            try:
                for i in range(0, len(pending), BATCH_SIZE):
                    chunk = pending[i:i + BATCH_SIZE]
                    body = {"queries": [
                        {"package": {"name": name, "ecosystem": eco}, "version": ver,
                         **({"page_token": tok} if tok else {})}
                        for _, eco, name, ver, tok in chunk
                    ]}
                    r = await self.client.post(OSV_BATCH, json=body, timeout=20)
                    r.raise_for_status()
                    results = r.json().get("results")
                    if not isinstance(results, list) or len(results) != len(chunk):
                        raise ValueError("unexpected OSV batch response shape")
                    batch_ok += 1
                    for (path, eco, name, ver, _), res in zip(chunk, results, strict=True):
                        if not isinstance(res, dict):
                            continue
                        for v in res.get("vulns") or []:
                            vid = str((v or {}).get("id") or "").strip()
                            if vid and _SAFE_VID.match(vid):
                                matched.append((vid, eco, name, ver, path))
                        ntok = res.get("next_page_token")
                        if isinstance(ntok, str) and ntok:
                            next_pending.append((path, eco, name, ver, ntok))
            except (httpx.HTTPError, ValueError, TypeError) as e:
                log.warning("OSV batch scan failed for %s: %s", repo_key, e)
                self.error = "OSV vulnerability database did not answer"
                problems.append(self.error)
                if batch_ok == 0:
                    return ScanResult("failed", self.cached_alerts(repo_key), "; ".join(problems))
                break
            pending = next_pending

        alerts: list[dict] = []
        seen: set[tuple[str, str]] = set()
        now = self.clock()
        vuln_failed = False
        for vid, eco, pkg, ver, lockfile in matched:
            if (vid, pkg) in seen:
                continue
            seen.add((vid, pkg))
            raw = await self._vuln(vid, now)
            if raw is None:
                vuln_failed = True
                alerts.append(_fallback_alert(vid, pkg, lockfile))
                continue
            alert = to_alert(raw, pkg, lockfile, self.score_lookup, eco=eco, ver=ver)
            if alert is not None:
                alerts.append(alert)

        if vuln_failed:
            problems.append("some OSV advisory details did not answer")
        if problems:
            return ScanResult("incomplete", alerts, "; ".join(problems))
        self.error = ""
        self.scan_cache[repo_key] = (shas, now, alerts)
        return ScanResult("ok", alerts)

    async def _vuln(self, vid: str, now: float) -> dict | None:
        cached = self.vuln_cache.get(vid)
        if cached and now - cached[0] < VULN_CACHE_TTL:
            return cached[1]
        try:
            r = await self.client.get(OSV_VULN + vid, timeout=20)
            r.raise_for_status()
            raw = r.json()
            if not isinstance(raw, dict):
                raise ValueError("unexpected OSV vulnerability response")
        except (httpx.HTTPError, ValueError, TypeError) as e:
            log.warning("OSV detail fetch failed for %s: %s", vid, e)
            return cached[1] if cached else None
        self.vuln_cache[vid] = (now, raw)
        return raw

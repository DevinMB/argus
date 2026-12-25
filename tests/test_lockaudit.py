"""Lockfile parsing and OSV vulnerability auditing (Rust, npm, Go, PyPI)."""

from __future__ import annotations

import json

import httpx
import pytest

from argus.lockaudit import (
    OSV_BATCH,
    OSV_VULN,
    LockAuditor,
    merge_alerts,
    parse_cargo_lock,
    parse_go_sum,
    parse_package_lock,
    parse_requirements,
)

CARGO_LOCK = """
version = 3

[[package]]
name = "framehub"
version = "0.1.0"

[[package]]
name = "libsqlite3-sys"
version = "0.30.1"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "crypto-bigint"
version = "0.5.5"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "chrono"
version = "0.4.46"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""


def test_lockfile_parsers_extract_third_party_packages():
    assert parse_cargo_lock(CARGO_LOCK) == [
        ("libsqlite3-sys", "0.30.1"),
        ("crypto-bigint", "0.5.5"),
        ("chrono", "0.4.46"),
    ]
    pkg_lock = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "node_modules/vite": {"version": "8.3.4"},
            "node_modules/a/node_modules/@scope/pkg": {"version": "2.1.0"},
        },
    })
    assert parse_package_lock(pkg_lock) == [("vite", "8.3.4"), ("@scope/pkg", "2.1.0")]
    go_sum = (
        "golang.org/x/net v0.17.0 h1:abc=\n"
        "golang.org/x/net v0.17.0/go.mod h1:def=\n"
    )
    assert parse_go_sum(go_sum) == [("golang.org/x/net", "0.17.0")]
    reqs = (
        "# comment\nfastapi==0.165.0 ; python_version >= '3.12'\n"
        "uvicorn[standard]==0.56.0\nhttpx>=0.27\n"
    )
    assert parse_requirements(reqs) == [("fastapi", "0.165.0"), ("uvicorn", "0.56.0")]


@pytest.mark.asyncio
async def test_lock_auditor_surfaces_rustsec_and_skips_informational():
    now = [1_800_000_000.0]
    calls = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        calls.append(url)
        if url == OSV_BATCH:
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "RUSTSEC-2026-0459"}]},
                {"vulns": [{"id": "RUSTSEC-2026-0387"}]},
                {"vulns": [{"id": "RUSTSEC-2026-0543"}]},
            ]})
        if url == OSV_VULN + "RUSTSEC-2026-0459":
            return httpx.Response(200, json={
                "id": "RUSTSEC-2026-0459",
                "summary": "libsqlite3-sys via C SQLite CVE-2026-119375",
                "aliases": ["CVE-2026-119375", "GHSA-72w2-rjgg-q729"],
                "published": "2026-10-30T12:00:00Z",
                "references": [{"url": "https://rustsec.org/advisories/RUSTSEC-2026-0459.html"}],
                "affected": [{"database_specific": {"informational": None}}],
            })
        if url == OSV_VULN + "RUSTSEC-2026-0387":
            return httpx.Response(200, json={
                "id": "RUSTSEC-2026-0387",
                "summary": "Timing variability in crypto-bigint",
                "published": "2026-10-23T12:00:00Z",
                "references": [{"url": "https://rustsec.org/advisories/RUSTSEC-2026-0387.html"}],
                "affected": [{"database_specific": {"informational": None}}],
            })
        if url == OSV_VULN + "RUSTSEC-2026-0543":
            return httpx.Response(200, json={
                "id": "RUSTSEC-2026-0543",
                "summary": "chrono is unmaintained",
                "affected": [{"database_specific": {"informational": "unmaintained"}}],
            })
        return httpx.Response(404)

    scores = {"CVE-2026-119375": 6.8}
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: now[0], score_lookup=scores.get)
        shas = (("server-rs/Cargo.lock", "blob1"),)
        alerts = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert [(a["id"], a["package"], a["severity"], a["cve"]) for a in alerts] == [
            ("RUSTSEC-2026-0459", "libsqlite3-sys", "medium", "CVE-2026-119375"),
            ("RUSTSEC-2026-0387", "crypto-bigint", "unrated", ""),
        ]
        assert alerts[0]["url"] == "https://rustsec.org/advisories/RUSTSEC-2026-0459.html"
        # Same blob SHA within 6h hits cache with zero extra requests.
        calls.clear()
        again = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert len(again) == 2 and calls == []


def test_merge_alerts_deduplicates_by_cve_and_ghsa():
    gh = [{"severity": "medium", "package": "libsqlite3-sys", "summary": "SQLite flaw",
           "cve": "CVE-2026-119375", "url": "https://github.com/a/b/security/dependabot/1"}]
    lock = [
        {"id": "RUSTSEC-2026-0459", "ghsa": "GHSA-72w2-rjgg-q729", "severity": "medium",
         "package": "libsqlite3-sys", "summary": "dup", "cve": "CVE-2026-119375",
         "url": "https://rustsec.org/advisories/RUSTSEC-2026-0459.html", "source": "lockfile"},
        {"id": "RUSTSEC-2026-0387", "ghsa": "", "severity": "unrated",
         "package": "crypto-bigint", "summary": "timing", "cve": "",
         "url": "https://rustsec.org/advisories/RUSTSEC-2026-0387.html", "source": "lockfile"},
    ]
    merged = merge_alerts(gh, lock)
    assert len(merged) == 2
    assert {a["package"] for a in merged} == {"libsqlite3-sys", "crypto-bigint"}

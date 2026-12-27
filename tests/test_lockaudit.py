"""Lockfile parsing and OSV vulnerability auditing (Rust, npm, Go, PyPI)."""

from __future__ import annotations

import json

import httpx
import pytest

from argus import lockaudit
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


def test_lockfile_parsers_extract_third_party_packages_and_skip_private_workspaces():
    assert parse_cargo_lock(CARGO_LOCK) == [
        ("libsqlite3-sys", "0.30.1"),
        ("crypto-bigint", "0.5.5"),
        ("chrono", "0.4.46"),
    ]
    pkg_lock = json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app", "version": "1.0.0"},
            "packages/internal-secret": {"name": "@private/secret", "version": "1.0.0"},
            "node_modules/@private/secret": {"resolved": "packages/internal-secret", "link": True},
            "node_modules/local-pkg": {"resolved": "file:../local-pkg", "version": "1.0.0"},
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
        res = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert res.status == "ok" and res.error == ""
        assert [(a["id"], a["package"], a["severity"], a["cve"]) for a in res.alerts] == [
            ("RUSTSEC-2026-0459", "libsqlite3-sys", "medium", "CVE-2026-119375"),
            ("RUSTSEC-2026-0387", "crypto-bigint", "unrated", ""),
        ]
        assert res.alerts[0]["url"] == "https://rustsec.org/advisories/RUSTSEC-2026-0459.html"
        # Same blob SHA within 6h hits cache with zero extra requests.
        calls.clear()
        again = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert again.status == "ok" and len(again.alerts) == 2 and calls == []


@pytest.mark.asyncio
async def test_osv_503_reports_failed_and_retries_next_poll():
    calls = 0

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        return httpx.Response(503)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: 1000.0)
        shas = (("server-rs/Cargo.lock", "blob1"),)
        res = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert res.status == "failed" and res.error and res.alerts == []
        assert auditor.needs_scan("frames", shas) is True
        await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert calls == 2


@pytest.mark.asyncio
async def test_vuln_detail_failure_keeps_unrated_fallback_and_retries():
    fail_detail = [True]

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url == OSV_BATCH:
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "RUSTSEC-2026-0459"}]},
                {"vulns": []},
                {"vulns": []},
            ]})
        if fail_detail[0]:
            return httpx.Response(503)
        return httpx.Response(200, json={
            "id": "RUSTSEC-2026-0459",
            "summary": "SQLite flaw",
            "aliases": ["CVE-2026-119375"],
            "references": [{"url": "https://rustsec.org/advisories/RUSTSEC-2026-0459.html"}],
            "affected": [{"database_specific": {"informational": None}}],
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: 1000.0,
                              score_lookup=lambda c: 6.8 if c == "CVE-2026-119375" else None)
        shas = (("server-rs/Cargo.lock", "blob1"),)
        res = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert res.status == "incomplete" and "details" in res.error
        assert len(res.alerts) == 1
        assert res.alerts[0]["id"] == "RUSTSEC-2026-0459"
        assert res.alerts[0]["severity"] == "unrated"
        assert auditor.needs_scan("frames", shas) is True
        # Once OSV recovers, next poll completes and caches cleanly.
        fail_detail[0] = False
        res2 = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert res2.status == "ok" and res2.alerts[0]["severity"] == "medium"
        assert auditor.needs_scan("frames", shas) is False


@pytest.mark.asyncio
async def test_unreadable_malformed_oversized_and_truncated_lockfiles_retry(monkeypatch):
    def handler(req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        return httpx.Response(200, json={"results": [{"vulns": []} for _ in body["queries"]]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: 1000.0)
        # Unreadable lockfile
        shas = (("Cargo.lock", "s1"),)
        r1 = await auditor.scan("a", shas, {"Cargo.lock": None})
        assert r1.status == "failed" and "could not be read" in r1.error
        assert auditor.needs_scan("a", shas) is True
        # Malformed TOML
        r2 = await auditor.scan("b", shas, {"Cargo.lock": "not = [valid"})
        assert r2.status == "failed" and "malformed" in r2.error
        assert auditor.needs_scan("b", shas) is True
        # Oversized lockfile
        monkeypatch.setattr(lockaudit, "MAX_LOCKFILE_BYTES", 20)
        r3 = await auditor.scan("c", shas, {"Cargo.lock": CARGO_LOCK})
        assert r3.status == "failed" and "size limit" in r3.error
        assert auditor.needs_scan("c", shas) is True
        # Truncated at package limit
        monkeypatch.setattr(lockaudit, "MAX_LOCKFILE_BYTES", 2_000_000)
        monkeypatch.setattr(lockaudit, "MAX_PACKAGES_PER_FILE", 2)
        r4 = await auditor.scan("d", shas, {"Cargo.lock": CARGO_LOCK})
        assert r4.status == "incomplete" and "package limit" in r4.error
        assert auditor.needs_scan("d", shas) is True


@pytest.mark.asyncio
async def test_querybatch_follows_next_page_token():
    reqs = []

    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url == OSV_BATCH:
            body = json.loads(req.content)
            reqs.append(body)
            if len(reqs) == 1:
                return httpx.Response(200, json={"results": [
                    {"vulns": [{"id": "RUSTSEC-2026-0001"}], "next_page_token": "tok2"},
                    {"vulns": []},
                    {"vulns": []},
                ]})
            assert body["queries"] == [{
                "package": {"name": "libsqlite3-sys", "ecosystem": "crates.io"},
                "version": "0.30.1", "page_token": "tok2",
            }]
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "RUSTSEC-2026-0002"}]},
            ]})
        vid = url.rsplit("/", 1)[-1]
        return httpx.Response(200, json={
            "id": vid, "summary": f"summary {vid}",
            "affected": [{"database_specific": {"informational": None}}],
        })

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: 1000.0)
        shas = (("server-rs/Cargo.lock", "blob1"),)
        res = await auditor.scan("frames", shas, {"server-rs/Cargo.lock": CARGO_LOCK})
        assert res.status == "ok"
        assert {a["id"] for a in res.alerts} == {"RUSTSEC-2026-0001", "RUSTSEC-2026-0002"}


def test_merge_alerts_deduplicates_by_cve_and_ghsa():
    gh = [
        {"id": "GHSA-72w2-rjgg-q729", "ghsa": "GHSA-72w2-rjgg-q729",
         "severity": "medium", "package": "libsqlite3-sys", "summary": "SQLite flaw",
         "cve": "CVE-2026-119375", "url": "https://github.com/a/b/security/dependabot/1"},
        {"id": "GHSA-rr9w-vmjp-9cg9", "ghsa": "GHSA-rr9w-vmjp-9cg9",
         "severity": "medium", "package": "pillow", "summary": "ImageMath flaw",
         "cve": "", "url": "https://github.com/a/b/security/dependabot/2"},
    ]
    lock = [
        {"id": "RUSTSEC-2026-0459", "ghsa": "GHSA-72w2-rjgg-q729", "severity": "medium",
         "package": "libsqlite3-sys", "summary": "dup", "cve": "CVE-2026-119375",
         "url": "https://rustsec.org/advisories/RUSTSEC-2026-0459.html", "source": "lockfile"},
        {"id": "GHSA-rr9w-vmjp-9cg9", "ghsa": "GHSA-rr9w-vmjp-9cg9", "severity": "medium",
         "package": "pillow", "summary": "dup without cve", "cve": "",
         "url": "https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9", "source": "lockfile"},
        {"id": "RUSTSEC-2026-0387", "ghsa": "", "severity": "unrated",
         "package": "crypto-bigint", "summary": "timing", "cve": "",
         "url": "https://rustsec.org/advisories/RUSTSEC-2026-0387.html", "source": "lockfile"},
    ]
    merged = merge_alerts(gh, lock)
    assert len(merged) == 3
    assert {a["package"] for a in merged} == {"libsqlite3-sys", "pillow", "crypto-bigint"}


def test_to_alert_multi_branch_fixed_in():
    # 1. Only last_affected exists -> fixed_in is None.
    only_last = {
        "id": "GHSA-rr9w-vmjp-9cg9",
        "summary": "Pillow ImageMath flaw",
        "database_specific": {"severity": "MODERATE"},
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "Pillow"},
            "ranges": [{"type": "ECOSYSTEM", "events": [
                {"introduced": "0"}, {"last_affected": "13.0.0"},
            ]}],
        }],
    }
    a1 = lockaudit.to_alert(only_last, "pillow", "requirements.txt", eco="PyPI", ver="13.0.0")
    assert a1 is not None
    assert a1["id"] == "GHSA-rr9w-vmjp-9cg9"
    assert a1["ghsa"] == "GHSA-rr9w-vmjp-9cg9"
    assert a1["severity"] == "medium"
    assert a1["fixed_in"] is None

    # 2. Only an older branch (12.1.1) has a fix for installed 13.0.0 -> fixed_in is None.
    older_branch = {
        "id": "GHSA-rr9w-vmjp-9cg9",
        "summary": "Pillow ImageMath flaw",
        "database_specific": {"severity": "MODERATE"},
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "Pillow"},
                "ranges": [
                    {"type": "ECOSYSTEM", "events": [
                        {"introduced": "12.0.0"}, {"fixed": "12.1.1"},
                    ]},
                    {"type": "ECOSYSTEM", "events": [
                        {"introduced": "13.0.0"}, {"last_affected": "13.0.0"},
                    ]},
                    # GIT commit hashes must be ignored.
                    {"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "deadbeef"}]},
                ],
            },
            # Different package or ecosystem must be ignored.
            {
                "package": {"ecosystem": "npm", "name": "pillow"},
                "ranges": [{"type": "SEMVER", "events": [
                    {"introduced": "0"}, {"fixed": "13.0.1"},
                ]}],
            },
        ],
    }
    a2 = lockaudit.to_alert(older_branch, "pillow", "requirements.txt", eco="PyPI", ver="13.0.0")
    assert a2["fixed_in"] is None
    # On the 12.x branch, 12.1.1 IS a fix for 12.0.5.
    a2_old = lockaudit.to_alert(
        older_branch, "pillow", "requirements.txt", eco="PyPI", ver="12.0.5")
    assert a2_old["fixed_in"] == "12.1.1"

    # 3. Once 13.1.0 > 13.0.0 ships (even alongside 14.0.0), lowest fixed > 13.0.0 is "13.1.0".
    fixed_shipped = {
        "id": "GHSA-rr9w-vmjp-9cg9",
        "summary": "Pillow ImageMath flaw",
        "database_specific": {"severity": "MODERATE"},
        "affected": [{
            "package": {"ecosystem": "PyPI", "name": "Pillow"},
            "ranges": [
                {"type": "ECOSYSTEM", "events": [{"introduced": "12.0.0"}, {"fixed": "12.1.1"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "13.0.0"}, {"fixed": "13.1.0"}]},
                {"type": "ECOSYSTEM", "events": [{"introduced": "14.0.0"}, {"fixed": "14.0.0"}]},
            ],
        }],
    }
    a3 = lockaudit.to_alert(fixed_shipped, "pillow", "requirements.txt", eco="PyPI", ver="13.0.0")
    assert a3["fixed_in"] == "13.1.0"


@pytest.mark.asyncio
async def test_lock_auditor_passes_eco_and_version_into_fixed_in():
    def handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url == OSV_BATCH:
            return httpx.Response(200, json={"results": [
                {"vulns": [{"id": "GHSA-rr9w-vmjp-9cg9"}]},
            ]})
        if url == OSV_VULN + "GHSA-rr9w-vmjp-9cg9":
            return httpx.Response(200, json={
                "id": "GHSA-rr9w-vmjp-9cg9",
                "summary": "Pillow ImageMath flaw",
                "database_specific": {"severity": "MODERATE"},
                "affected": [{
                    "package": {"ecosystem": "PyPI", "name": "Pillow"},
                    "ranges": [
                        {"type": "ECOSYSTEM", "events": [
                            {"introduced": "12.0.0"}, {"fixed": "12.1.1"}]},
                        {"type": "ECOSYSTEM", "events": [
                            {"introduced": "13.0.0"}, {"last_affected": "13.0.0"}]},
                    ],
                }],
            })
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        auditor = LockAuditor(client, clock=lambda: 1000.0)
        res = await auditor.scan(
            "atlas", (("requirements.txt", "sha1"),), {"requirements.txt": "pillow==13.0.0\n"})
        assert res.status == "ok" and len(res.alerts) == 1
        assert res.alerts[0]["id"] == "GHSA-rr9w-vmjp-9cg9"
        assert res.alerts[0]["fixed_in"] is None

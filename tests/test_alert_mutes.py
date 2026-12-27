"""Muting seen security advisories, unfixed distinction, cross-source continuity,
auto-return with memory, pruning, and API round-trip."""

from __future__ import annotations

import logging
import textwrap

import httpx
from fastapi.testclient import TestClient
from test_auth import PASSWORD, sign_up
from test_github import GH, ISO, NOW, fake_github

from argus import lockaudit
from argus.alerts import Alerter
from argus.app import create_app
from argus.github import Poller, evaluate_alerts, is_actionable, stuck_fixes, track
from argus.runtime import Runtime
from argus.settings import Settings, load_key
from argus.state import MUTE_FOR_30D, Store

DAY = 86400


def _alert(**over) -> dict:
    base = {
        "id": "GHSA-rr9w-vmjp-9cg9",
        "ghsa": "GHSA-rr9w-vmjp-9cg9",
        "cve": "CVE-2026-9999",
        "severity": "medium",
        "package": "pillow",
        "summary": "ImageMath out-of-bounds",
        "fixed_in": None,
        "created_at": NOW - 3 * DAY,
        "url": "https://osv.dev/vulnerability/GHSA-rr9w-vmjp-9cg9",
        "source": "lockfile",
        "lockfile": "requirements.txt",
        "pr": None,
    }
    base.update(over)
    return base


def test_actionable_classification():
    # Unfixed medium/high/low/unrated (not exploited) -> waiting, not actionable.
    for sev in ("high", "medium", "low", "unrated"):
        assert is_actionable(_alert(severity=sev, fixed_in=None)) is False
    # Unfixed critical or CISA KEV -> actionable.
    assert is_actionable(_alert(severity="critical", fixed_in=None)) is True
    assert is_actionable(
        _alert(severity="medium", fixed_in=None, cve="CVE-2026-1111"),
        exploited=lambda c: c == "CVE-2026-1111",
    ) is True
    # Fixed with no PR -> actionable.
    assert is_actionable(_alert(severity="medium", fixed_in="13.1.0")) is True
    # Fixed with auto-merging PR green or running -> waiting, not actionable.
    assert is_actionable(_alert(
        fixed_in="13.1.0",
        pr={"number": 45, "url": "https://x/45", "waits_for_you": False, "ci": "running"},
    )) is False
    assert is_actionable(_alert(
        fixed_in="13.1.0",
        pr={"number": 45, "url": "https://x/45", "waits_for_you": False, "ci": "success"},
    )) is False
    # Fixed with PR waiting for you or failing CI -> actionable.
    assert is_actionable(_alert(
        fixed_in="13.1.0",
        pr={"number": 45, "url": "https://x/45", "waits_for_you": True, "ci": "success"},
    )) is True
    assert is_actionable(_alert(
        fixed_in="13.1.0",
        pr={"number": 45, "url": "https://x/45", "waits_for_you": False, "ci": "failure"},
    )) is True


def test_until_fix_returns_with_memory_when_fix_ships(tmp_path):
    store = Store(tmp_path / "a.db")
    store.mute_alert(
        "Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_fix",
        "atlas does not use ImageMath.", NOW, muted_severity="medium",
    )
    mutes = store.alert_mutes("Owner/atlas")
    # While fixed_in is None, mute is active.
    open_a, muted_a = evaluate_alerts([_alert(fixed_in=None)], [], mutes, NOW + DAY)
    assert open_a == []
    assert len(muted_a) == 1
    assert muted_a[0]["mute"]["note"] == "atlas does not use ImageMath."

    # Once fixed_in appears, alert returns to open list with reason and original note.
    open_b, muted_b = evaluate_alerts([_alert(fixed_in="13.1.0")], [], mutes, NOW + 2 * DAY)
    assert muted_b == []
    assert len(open_b) == 1
    assert open_b[0]["actionable"] is True
    assert open_b[0]["returned"] == {
        "alert_id": "GHSA-rr9w-vmjp-9cg9",
        "reason": "fixed in 13.1.0",
        "note": "atlas does not use ImageMath.",
        "muted_at": NOW,
    }


def test_for_30d_returns_after_30_days_or_on_escalation(tmp_path):
    store = Store(tmp_path / "a.db")
    store.mute_alert(
        "Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "for_30d",
        "waiting for upstream minor", NOW, muted_severity="medium",
    )
    mutes = store.alert_mutes("Owner/atlas")
    alert = _alert(fixed_in="13.1.0")
    # Day 29: still muted.
    open_a, muted_a = evaluate_alerts([alert], [], mutes, NOW + 29 * DAY)
    assert open_a == [] and len(muted_a) == 1
    # Day 30: returned with reason and note.
    open_b, muted_b = evaluate_alerts([alert], [], mutes, NOW + MUTE_FOR_30D)
    assert muted_b == [] and len(open_b) == 1
    assert open_b[0]["returned"]["reason"] == "30-day mute ended"
    assert open_b[0]["returned"]["note"] == "waiting for upstream minor"
    # Escalation to critical breaks for_30d early.
    open_c, muted_c = evaluate_alerts(
        [_alert(fixed_in="13.1.0", severity="critical")], [], mutes, NOW + DAY)
    assert muted_c == [] and open_c[0]["returned"]["reason"] == "now marked critical"


def test_until_unmuted_returns_on_critical_escalation_or_kev(tmp_path):
    store = Store(tmp_path / "a.db")
    store.mute_alert(
        "Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_unmuted",
        "not reachable", NOW, muted_severity="medium",
    )
    mutes = store.alert_mutes("Owner/atlas")
    # Stays muted even when a fix ships or 90 days pass.
    open_a, muted_a = evaluate_alerts([_alert(fixed_in="13.1.0")], [], mutes, NOW + 90 * DAY)
    assert open_a == [] and len(muted_a) == 1
    # Returns if severity escalates to critical.
    open_b, muted_b = evaluate_alerts(
        [_alert(severity="critical")], [], mutes, NOW + DAY)
    assert muted_b == []
    assert open_b[0]["returned"]["reason"] == "now marked critical"
    assert open_b[0]["returned"]["note"] == "not reachable"
    # Returns if CVE enters CISA KEV.
    open_c, muted_c = evaluate_alerts(
        [_alert(severity="medium", cve="CVE-2026-9999")], [], mutes, NOW + DAY,
        exploited=lambda c: c == "CVE-2026-9999",
    )
    assert muted_c == []
    assert open_c[0]["returned"]["reason"] == "actively exploited"

    # If explicitly muted while already critical, it stays muted (unless KEV).
    store.mute_alert(
        "Owner/atlas", "GHSA-crit-0000-0001", "until_unmuted",
        "mitigated by firewall", NOW, muted_severity="critical",
    )
    crit = _alert(id="GHSA-crit-0000-0001", ghsa="GHSA-crit-0000-0001",
                  cve="CVE-2026-7777", severity="critical")
    open_d, muted_d = evaluate_alerts([crit], [], store.alert_mutes("Owner/atlas"), NOW + DAY)
    assert open_d == [] and len(muted_d) == 1
    # Entering KEV still returns it.
    open_e, muted_e = evaluate_alerts(
        [crit], [], store.alert_mutes("Owner/atlas"), NOW + DAY,
        exploited=lambda c: c == "CVE-2026-7777",
    )
    assert muted_e == [] and open_e[0]["returned"]["reason"] == "actively exploited"


def test_cross_source_continuity_between_lockfile_and_dependabot(tmp_path):
    store = Store(tmp_path / "a.db")
    # Owner mutes the OSV lockfile alert by GHSA ID.
    store.mute_alert(
        "Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_fix",
        "atlas does not use ImageMath", NOW, muted_severity="medium",
    )
    lock_alert = _alert(id="GHSA-rr9w-vmjp-9cg9", ghsa="GHSA-rr9w-vmjp-9cg9", cve="")
    # Later GitHub Dependabot publishes an alert for the same GHSA ID (no CVE, Dependabot URL).
    gh_alert = {
        "id": "GHSA-rr9w-vmjp-9cg9",
        "ghsa": "GHSA-rr9w-vmjp-9cg9",
        "cve": "",
        "severity": "medium",
        "package": "pillow",
        "summary": "Pillow ImageMath issue",
        "fixed_in": None,
        "created_at": NOW,
        "url": "https://github.com/Owner/atlas/security/dependabot/1",
        "source": "dependabot",
    }
    merged = lockaudit.merge_alerts([gh_alert], [lock_alert])
    assert len(merged) == 1 and merged[0]["source"] == "dependabot"
    open_a, muted_a = evaluate_alerts(merged, [], store.alert_mutes("Owner/atlas"), NOW + DAY)
    assert open_a == []
    assert len(muted_a) == 1
    assert muted_a[0]["mute"]["note"] == "atlas does not use ImageMath"


def test_stuck_fixes_skips_actively_muted_and_alerts_on_escalation(tmp_path):
    store = Store(tmp_path / "a.db")
    pr = {"number": 45, "title": "Bump pillow from 12.0.0 to 13.0.0",
          "url": "https://github.com/Owner/atlas/pull/45", "ci": "success", "waits_for_you": True}
    crit = _alert(severity="critical", fixed_in="13.0.0")
    st = {"alerts": [crit], "updates": [pr]}
    # Unmuted -> pages via stuck_fixes.
    assert len(stuck_fixes(st)) == 1
    # Muted while critical with until_unmuted -> skipped.
    store.mute_alert("Owner/atlas", crit["id"], "until_unmuted", "known", NOW,
                     muted_severity="critical")
    assert stuck_fixes(st, mutes=store.alert_mutes("Owner/atlas"), now=NOW + DAY) == []
    # If muted while medium and later escalated to critical -> mute breaks -> pages!
    store.mute_alert("Owner/atlas", crit["id"], "until_unmuted", "was medium", NOW,
                     muted_severity="medium")
    assert len(stuck_fixes(st, mutes=store.alert_mutes("Owner/atlas"), now=NOW + DAY)) == 1


def test_transient_missing_polls_do_not_delete_mutes_but_30d_absence_prunes(tmp_path):
    store = Store(tmp_path / "a.db")
    store.mute_alert("Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_fix", "note", NOW)
    # Day 10: alert still seen -> last_seen refreshed.
    store.touch_alert_mutes("Owner/atlas", {"GHSA-rr9w-vmjp-9cg9"}, NOW + 10 * DAY)
    # Day 11: transient missing poll (not touched) + prune -> mute survives!
    assert store.prune_alert_mutes(NOW + 11 * DAY, repo="Owner/atlas") == 0
    assert len(store.alert_mutes("Owner/atlas")) == 1
    # Day 39 (29 days after last_seen) -> still survives.
    assert store.prune_alert_mutes(NOW + 39 * DAY, repo="Owner/atlas") == 0
    assert len(store.alert_mutes("Owner/atlas")) == 1
    # Day 41 (31 days after last_seen) -> pruned!
    assert store.prune_alert_mutes(NOW + 41 * DAY, repo="Owner/atlas") == 1
    assert store.alert_mutes("Owner/atlas") == []


async def test_dependabot_fields_pr_attachment_and_api_mute_roundtrip(tmp_path, prober, caplog):
    caplog.set_level(logging.WARNING, logger="argus")
    cfg_path = tmp_path / "argus.yml"
    cfg_path.write_text(textwrap.dedent("""
        checks:
          - {name: web, kind: http, target: "http://127.0.0.1:1/", site: B}
        github: {owner: Owner}
        repos:
          - {name: atlas}
    """))
    now = [NOW]
    overrides = {
        "/repos/Owner/atlas/pulls?open": [
            {"number": 45, "title": "Bump requests from 2.31.0 to 2.32.0",
             "html_url": "https://github.com/Owner/atlas/pull/45", "created_at": ISO,
             "user": {"login": "dependabot[bot]"}, "head": {"sha": "p45"}, "labels": []},
        ],
        "/repos/Owner/atlas/pulls?closed": [],
        "/repos/Owner/atlas/actions/workflows/ci.yml/runs": {"workflow_runs": []},
        "/repos/Owner/atlas/actions/runs": {"workflow_runs": [
            {"status": "in_progress", "conclusion": None},
        ]},
        "/repos/Owner/atlas/dependabot/alerts": [
            {
                "number": 7,
                "security_vulnerability": {
                    "severity": "medium",
                    "package": {"name": "pillow"},
                    "first_patched_version": None,
                },
                "security_advisory": {
                    "ghsa_id": "GHSA-rr9w-vmjp-9cg9",
                    "cve_id": "CVE-2026-9999",
                    "summary": "ImageMath flaw",
                },
                "created_at": "2027-01-10T00:00:00Z",
                "html_url": "https://github.com/Owner/atlas/security/dependabot/7",
            },
            {
                "number": 8,
                "security_vulnerability": {
                    "severity": "high",
                    "package": {"name": "requests"},
                    "first_patched_version": {"identifier": "2.32.0"},
                },
                "security_advisory": {
                    "ghsa_id": "GHSA-req0-0000-0001",
                    "cve_id": None,
                    "summary": "Session leak",
                },
                "created_at": "2027-01-10T00:00:00Z",
                "html_url": "https://github.com/Owner/atlas/security/dependabot/8",
            },
        ],
    }
    transport, _ = fake_github(overrides)
    db_path = tmp_path / "argus.db"
    rt = Runtime(cfg_path, db_path, prober=prober, clock=lambda: now[0])
    gh = Poller("t0k", clock=lambda: now[0], transport=transport)
    await gh.poll(GH, rt.config.repos)

    with TestClient(create_app(rt, start_scheduler=False, poller=gh)) as client:
        csrf = {"X-CSRF-Token": sign_up(client, caplog)["csrf"]}
        u = client.get("/api/updates").json()
        atlas = u["repos"][0]
        by_pkg = {a["package"]: a for a in atlas["alerts"]}
        # Unfixed pillow alert -> fixed_in None, actionable False, canonical id/ghsa.
        assert by_pkg["pillow"]["id"] == "GHSA-rr9w-vmjp-9cg9"
        assert by_pkg["pillow"]["ghsa"] == "GHSA-rr9w-vmjp-9cg9"
        assert by_pkg["pillow"]["fixed_in"] is None
        assert by_pkg["pillow"]["pr"] is None
        assert by_pkg["pillow"]["actionable"] is False
        # Requests alert has fixed_in + running auto-merging PR -> pr attached, not actionable.
        assert by_pkg["requests"]["id"] == "GHSA-req0-0000-0001"
        assert by_pkg["requests"]["fixed_in"] == "2.32.0"
        assert by_pkg["requests"]["pr"] == {
            "number": 45, "url": "https://github.com/Owner/atlas/pull/45",
            "waits_for_you": False, "ci": "running",
        }
        assert by_pkg["requests"]["actionable"] is False

        # Auth/CSRF and validation checks.
        url = "/api/updates/Owner/atlas/alerts/GHSA-rr9w-vmjp-9cg9/mute"
        assert client.put(url, json={"mode": "until_fix"}).status_code == 403
        assert client.put(
            "/api/updates/Owner/nope/alerts/GHSA-rr9w-vmjp-9cg9/mute",
            headers=csrf, json={"mode": "until_fix"},
        ).status_code == 404
        assert client.put(
            "/api/updates/Owner/atlas/alerts/x/mute",
            headers=csrf, json={"mode": "until_fix"},
        ).status_code == 422
        assert client.put(url, headers=csrf, json={"mode": "forever"}).status_code == 422

        # Mute pillow alert with padded note > 240 chars -> stripped and capped at 240.
        long_note = "  atlas does not use ImageMath " + ("x" * 260) + "  "
        r = client.put(url, headers=csrf, json={"mode": "until_fix", "note": long_note})
        assert r.status_code == 200, r.text
        body = r.json()
        assert [a["package"] for a in body["alerts"]] == ["requests"]
        assert len(body["muted_alerts"]) == 1
        assert body["muted_alerts"][0]["id"] == "GHSA-rr9w-vmjp-9cg9"
        assert len(body["muted_alerts"][0]["mute"]["note"]) == 240
        assert body["muted_alerts"][0]["mute"]["note"].startswith("atlas does not use ImageMath")
        assert body["muted_alerts"][0]["mute"]["muted_severity"] == "medium"

    # Restart Argus with the same SQLite DB: mute persists!
    rt2 = Runtime(cfg_path, db_path, prober=prober, clock=lambda: now[0])
    gh2 = Poller("t0k", clock=lambda: now[0], transport=transport)
    await gh2.poll(GH, rt2.config.repos)
    with TestClient(create_app(rt2, start_scheduler=False, poller=gh2)) as client2:
        # Already signed up -> log in.
        login = client2.post("/api/login", json={"password": PASSWORD}).json()
        csrf2 = {"X-CSRF-Token": login["csrf"]}
        atlas2 = client2.get("/api/updates").json()["repos"][0]
        assert [a["package"] for a in atlas2["alerts"]] == ["requests"]
        assert len(atlas2["muted_alerts"]) == 1

        # Unmute restores it.
        r = client2.delete(
            "/api/updates/Owner/atlas/alerts/GHSA-rr9w-vmjp-9cg9/mute", headers=csrf2)
        assert r.status_code == 200, r.text
        restored = r.json()
        assert {a["package"] for a in restored["alerts"]} == {"pillow", "requests"}
        assert restored["muted_alerts"] == []

        # Mute for_30d, advance clock past 30 days -> Returned banner appears, DELETE clears it.
        client2.put(
            "/api/updates/Owner/atlas/alerts/GHSA-req0-0000-0001/mute",
            headers=csrf2, json={"mode": "for_30d", "note": "checked once"},
        )
        now[0] += MUTE_FOR_30D + 60
        # Jumping 30 days expires the admin session; sign in again.
        login3 = client2.post("/api/login", json={"password": PASSWORD}).json()
        csrf3 = {"X-CSRF-Token": login3["csrf"]}
        ret_repo = client2.get("/api/updates").json()["repos"][0]
        req_alert = next(a for a in ret_repo["alerts"] if a["package"] == "requests")
        assert req_alert["returned"]["reason"] == "30-day mute ended"
        assert req_alert["returned"]["note"] == "checked once"
        cleared = client2.delete(
            "/api/updates/Owner/atlas/alerts/GHSA-req0-0000-0001/mute", headers=csrf3).json()
        req_after = next(a for a in cleared["alerts"] if a["package"] == "requests")
        assert req_after["returned"] is None


async def test_poll_hook_touches_seen_mutes_and_prunes_after_30d_absent(tmp_path, prober):
    cfg_path = tmp_path / "argus.yml"
    cfg_path.write_text(textwrap.dedent("""
        checks:
          - {name: web, kind: http, target: "http://127.0.0.1:1/", site: B}
        github: {owner: Owner}
        repos:
          - {name: atlas}
    """))
    now = [NOW]
    alerts_payload: list[dict] = [{
        "number": 7,
        "security_vulnerability": {
            "severity": "medium", "package": {"name": "pillow"}, "first_patched_version": None,
        },
        "security_advisory": {
            "ghsa_id": "GHSA-rr9w-vmjp-9cg9", "cve_id": None, "summary": "ImageMath flaw",
        },
        "created_at": "2027-01-10T00:00:00Z",
        "html_url": "https://github.com/Owner/atlas/security/dependabot/7",
    }]

    def make_transport():
        return fake_github({
            "/repos/Owner/atlas/pulls?open": [],
            "/repos/Owner/atlas/pulls?closed": [],
            "/repos/Owner/atlas/actions/workflows/ci.yml/runs": {"workflow_runs": []},
            "/repos/Owner/atlas/actions/runs": {"workflow_runs": []},
            "/repos/Owner/atlas/dependabot/alerts": list(alerts_payload),
        })[0]

    rt = Runtime(cfg_path, tmp_path / "argus.db", prober=prober, clock=lambda: now[0])
    gh = Poller("t0k", clock=lambda: now[0], transport=make_transport())
    with TestClient(create_app(rt, start_scheduler=False, poller=gh)):
        rt.store.mute_alert("Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_fix", "note", now[0])
        # Day 10: alert still present in poll -> last_seen advances.
        now[0] += 10 * DAY
        await gh.poll(GH, rt.config.repos)
        assert rt.store.alert_mutes("Owner/atlas")[0]["last_seen"] == now[0]
        # Day 11: alert transiently disappears -> mute survives.
        alerts_payload.clear()
        gh.client = httpx.AsyncClient(
            base_url="https://api.github.com", transport=make_transport(),
            headers={"Authorization": "Bearer t0k"},
        )
        now[0] += DAY
        await gh.poll(GH, rt.config.repos)
        assert len(rt.store.alert_mutes("Owner/atlas")) == 1
        # Day 42 (32 days since last seen) -> mute pruned automatically.
        now[0] += 31 * DAY
        await gh.poll(GH, rt.config.repos)
        assert rt.store.alert_mutes("Owner/atlas") == []


async def test_alerter_skips_muted_stuck_fix(tmp_path, prober, clock):
    cfg_path = tmp_path / "argus.yml"
    cfg_path.write_text(textwrap.dedent("""
        checks:
          - {name: web, kind: ping, target: h}
        github: {owner: Owner}
        repos:
          - {name: atlas}
    """))
    rt = Runtime(cfg_path, tmp_path / "argus.db", prober=prober, clock=clock)
    settings = Settings(rt.store.db, load_key(tmp_path / "argus.key"))
    gh = Poller("t0k", clock=clock)
    gh.repos = {
        "atlas": {
            "name": "atlas", "owner": "Owner", "repo": "atlas",
            "alerts": [_alert(severity="critical", fixed_in="13.0.0")],
            "updates": [{"number": 45, "title": "Bump pillow from 12.0.0 to 13.0.0",
                         "url": "https://x/45", "ci": "success", "waits_for_you": True}],
        },
    }
    alerter = Alerter(rt, settings, httpx.AsyncClient())
    alerter.gh = gh
    assert "app-fix:atlas:pillow" in alerter.problems()
    rt.store.mute_alert("Owner/atlas", "GHSA-rr9w-vmjp-9cg9", "until_unmuted",
                        "accepted risk", clock(), muted_severity="critical")
    assert "app-fix:atlas:pillow" not in alerter.problems()
    await alerter.client.aclose()
    await gh.aclose()


def test_track_text_for_actionable_unfixed_and_muted_alerts():
    base = {
        "name": "atlas", "url": "https://github.com/Owner/atlas", "check": None,
        "updates": [], "merged": [], "main": None, "stack": None,
        "dependabot": {"last_run": NOW - 60, "failed": None, "url": None},
    }
    # 1. Unfixed medium only -> "1 unfixed security alert"
    s1 = track({**base, "alerts": [_alert(fixed_in=None, actionable=False)]}, None, {}, NOW)[0]
    assert "1 unfixed security alert" in s1["detail"]
    assert "open security alert" not in s1["detail"]
    # 2. Actionable alert -> "1 open security alert"
    s2 = track({**base, "alerts": [_alert(fixed_in="13.1.0", actionable=True)]}, None, {}, NOW)[0]
    assert "1 open security alert" in s2["detail"]
    # 3. No unmuted alerts (all muted) -> no alert text
    s3 = track({**base, "alerts": []}, None, {}, NOW)[0]
    assert "security alert" not in s3["detail"]

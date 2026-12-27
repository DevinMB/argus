import { describe, expect, it } from "vitest";
import { acrossSites, alertStatusChip, alertSummary, attackVectorLabel, attention, backupLabel, failedUnits, filterHostTree, guestsNet, hostChecks, hostNeedsAction, hostsSummary, installHelp, guestHostName, hostSub, hostTree, muteReturnLabel, overviewHeadline, overviewIssues, patchLabel, patchNowBlocker, returnedText, bytes, diskTone, hostSentence, sortContainers, errorText, pagingSentence, watcherSentence, jobLine, took, ago, agoText, filterChecks, groupChecks, headline, isPublic, joinList, ringOrder, safeHashHref, safeHref, safeHttpHref, siteName, siteNote, summarize, jobResult, lifecycle, lifecycleHeadline, nextRun, recentMerges, scheduleDay, tidyTitle, httpText, endpoint, duplicates, placeOf, machineOf, advisoryUrl, cvss, hostStatus, hostTone, updatesScheduleNote, updatesSummary, updatesWaiting, pickedByDefault , companionsSummary, lastSeenOnly, guestTone, gazeAt, wanderGaze, GAZE_REACH } from "./lib.js";

const c = (name, status, extra = {}) => ({
  name, status, site: "B", group: "apps", target: `http://${name}/`, ...extra,
});

describe("summarize", () => {
  it("counts each status and treats anything else as unknown", () => {
    expect(summarize([c("a", "up"), c("b", "down"), c("c", "weird")])).toEqual({
      total: 3, up: 1, failing: 0, down: 1, unknown: 1, paused: 0,
    });
  });
});

describe("groupChecks", () => {
  it("keeps the config's group order and puts the worst check first in each", () => {
    const out = groupChecks([
      c("b", "up", { group: "z" }), c("a", "up"), c("c", "down"), c("d", "failing"),
    ]);
    expect(out.map(([g, l]) => [g, l.map((x) => x.name)])).toEqual([
      ["z", ["b"]], ["apps", ["c", "d", "a"]],
    ]);
  });
});

describe("ringOrder", () => {
  it("keeps each site in one arc, in the configured order", () => {
    const checks = [c("x", "up", { site: "A" }), c("y", "up"), c("w", "up", { site: "A" })];
    expect(ringOrder(checks, ["B", "A"]).map((x) => x.name)).toEqual(["y", "w", "x"]);
    expect(ringOrder(checks, ["A", "B"]).map((x) => x.name)).toEqual(["w", "x", "y"]);
  });
});

describe("isPublic", () => {
  it.each([
    [{ kind: "http", target: "https://status.example.com/" }, true],
    [{ kind: "http", target: "http://192.0.2.5:8123/" }, false],
    [{ kind: "http", target: "http://homepage:3000/" }, false],
    [{ kind: "tcp", target: "192.0.2.250:9092" }, false],
  ])("%o -> %s", (check, want) => expect(isPublic(check)).toBe(want));
});

describe("filterChecks", () => {
  const all = [c("vault", "down"), c("kafka", "failing", { site: "A" }), c("web", "up")];
  it("problems means down or failing", () => {
    expect(filterChecks(all, { status: "problems" }).map((x) => x.name)).toEqual(["vault", "kafka"]);
  });
  it("filters by site and free text over name, target and group", () => {
    expect(filterChecks(all, { site: "A" }).map((x) => x.name)).toEqual(["kafka"]);
    expect(filterChecks(all, { q: "WEB/" }).map((x) => x.name)).toEqual(["web"]);
  });
  it("matches the tags a tile shows", () => {
    const tagged = [
      c("shop", "up", { kind: "http", target: "https://shop.example.com/", severity: "critical" }),
      c("lan", "up", { kind: "tcp", target: "192.168.1.2:5432", site: "A", severity: "warning" }),
    ];
    const names = (q) => filterChecks(tagged, { q, sites: { A: "Remote", B: "Home" } }).map((x) => x.name);
    expect(names("public")).toEqual(["shop"]);
    expect(names("pages")).toEqual(["shop"]);
    expect(names("HOME")).toEqual(["shop"]);
    expect(names("tcp")).toEqual(["lan"]);
    expect(names("site a")).toEqual(["lan"]);
    expect(names("remote")).toEqual(["lan"]);
  });
});

describe("ago", () => {
  it.each([[null, "never"], [-3, "now"], [42, "42s"], [600, "10m"], [7300, "2h"], [200000, "2d"]])(
    "%s -> %s", (s, want) => expect(ago(s)).toBe(want),
  );
});

describe("agoText", () => {
  it.each([[1, "just now"], [null, "never"], [600, "10m ago"]])(
    "%s -> %s", (s, want) => expect(agoText(s)).toBe(want),
  );
});

describe("joinList", () => {
  it.each([[[], ""], [["a"], "a"], [["a", "b"], "a and b"], [["a", "b", "c"], "a, b and c"]])(
    "%o -> %s", (items, want) => expect(joinList(items)).toBe(want),
  );
});

describe("headline and siteNote", () => {
  const s = (o) => ({ total: 3, up: 0, failing: 0, down: 0, unknown: 0, ...o });
  it("never says all up while checks are waiting", () => {
    expect(headline(s({ up: 2, unknown: 1 }))).toBe("Starting up.");
    expect(siteNote(s({ up: 2, unknown: 1 }))).toBe("1 waiting");
  });
  it("worst state wins", () => {
    expect(headline(s({ down: 1, failing: 1, unknown: 1 }))).toBe("Something is down.");
    expect(siteNote(s({ failing: 2, unknown: 1 }))).toBe("2 failing");
    expect(headline(s({ up: 3 }))).toBe("All quiet.");
    expect(headline(s({ total: 0 }))).toBe("Nothing watched yet.");
    expect(siteNote(s({ up: 3 }))).toBe("all up");
  });
  it("a paused check is quiet: no problem, but said", () => {
    expect(headline(s({ up: 2, paused: 1 }))).toBe("All quiet.");
    expect(siteNote(s({ up: 2, paused: 1 }))).toBe("1 paused");
  });
});

describe("siteName", () => {
  it("uses the configured name, falling back to the id", () => {
    expect(siteName({ B: "Home" }, "B")).toBe("Home");
    expect(siteName({ B: "Home" }, "A")).toBe("A");
    expect(siteName(undefined, "A")).toBe("A");
  });
});

describe("life cycle", () => {
  const step = (key, status, detail = `${key} ${status}`) => ({ key, status, title: key, detail });
  const DONE = ["updates", "merged", "built", "bumped", "deployed", "healthy"].map((k) => step(k, "done"));
  const repo = (extra = {}) => ({
    name: "shop", updates: [], merged: [], alerts: [], stack: { host: "box" },
    main: { sha: "abc1234", status: "success", title: "Bump httpx" }, track: DONE, ...extra,
  });
  const pr = (over) => ({ number: 1, title: "Bump vite", url: "https://x", ci: "running", waits_for_you: false, ...over });
  const swap = (key, status, detail) => DONE.map((s) => (s.key === key ? step(key, status, detail) : s));

  it("is up to date when every step is done, and says what runs where", () => {
    const s = lifecycle(repo());
    expect(s).toMatchObject({ column: "live", tone: "up", label: "Up to date", you: false });
    expect(s.sentence).toBe("Live on box. Last change: Bump httpx.");
  });
  it("a paused check is neither down nor needs you", () => {
    const s = lifecycle(repo({ track: swap("healthy", "paused", "web is paused: off for now") }));
    expect(s).toMatchObject({ column: "live", tone: "paused", label: "Paused", you: false });
    expect(s.sentence).toBe("Live on box. web is paused: off for now, so it does not page.");
  });
  it("says so when there is no health check, and when it ships inside another app", () => {
    expect(lifecycle(repo({ track: swap("healthy", "not_wired") })).sentence).toMatch(/no health check/);
    const lib = lifecycle(repo({ track: DONE.slice(0, 3), stack: null }));
    expect(lib.label).toBe("Up to date");
    expect(lib.sentence).toMatch(/ships inside another app/);
    // Found by "Connect GitHub": its deploy is unknown, so no claim about it.
    const found = lifecycle(repo({ track: DONE.slice(0, 3), stack: null, configured: false }));
    expect(found.sentence).toMatch(/Deployed outside Argus/);
    expect(lifecycle(repo({ main: null, branch: "trunk" })).sentence).toMatch(/No CI runs on trunk/);
  });
  it("puts each open update where it is: testing, merging, or waiting for you", () => {
    expect(lifecycle(repo({ updates: [pr()] }))).toMatchObject({ column: "testing", tone: "accent", you: false });
    expect(lifecycle(repo({ updates: [pr({ ci: "success" })] }))).toMatchObject({ column: "merging", you: false });
    expect(lifecycle(repo({ updates: [pr({ waits_for_you: true, ci: "success" })] })))
      .toMatchObject({ column: "merging", label: "Waits for you", you: true });
    const red = lifecycle(repo({ updates: [pr({ ci: "failure" }), pr({ number: 2, ci: "failure" })] }));
    expect(red).toMatchObject({ column: "testing", tone: "down", you: true });
    expect(red.sentence).toMatch(/and 1 more/);
  });
  it("follows a merged change through build and deploy", () => {
    expect(lifecycle(repo({ track: swap("built", "running") }))).toMatchObject({ column: "building", label: "Building" });
    expect(lifecycle(repo({ track: swap("built", "running") })).sentence).toBe("Building: Bump httpx");
    expect(lifecycle(repo({ track: swap("deployed", "running") }))).toMatchObject({ column: "deploying", you: false });
    expect(lifecycle(repo({ track: swap("built", "failed", "Failed at Tests") })))
      .toMatchObject({ column: "building", tone: "down", sentence: "Failed at Tests", you: true });
    expect(lifecycle(repo({ track: swap("healthy", "failed") }))).toMatchObject({ column: "live", label: "Down", you: true });
  });
  it("a broken step outranks a waiting major, which outranks one in CI", () => {
    const both = repo({ updates: [pr({ waits_for_you: true }), pr()], track: swap("bumped", "failed") });
    expect(lifecycle(both).label).toBe("Deploy stuck");
    expect(lifecycle(repo({ updates: [pr(), pr({ waits_for_you: true })] })).label).toBe("Waits for you");
  });
  it("says when it went live, and flags a failing Dependabot", () => {
    const live = DONE.map((s) => (s.key === "deployed" ? { ...s, at: 123 } : s));
    expect(lifecycle(repo({ track: live })).deployedAt).toBe(123);
    const dep = lifecycle(repo({ track: swap("updates", "failed", "Dependabot's last look failed: pip") }));
    expect(dep).toMatchObject({ label: "Dependabot failing", you: true, column: "testing" });
    const uncovered = lifecycle(repo({ missing_dependabot: [{ ecosystem: "cargo", directory: "/server-rs" }] }));
    expect(uncovered).toMatchObject({ label: "Not fully watched", you: true, tone: "failing" });
    expect(uncovered.sentence).toContain("cargo (/server-rs)");
  });
  it("leads the page with one sentence", () => {
    const up = { you: false, tone: "up" };
    expect(lifecycleHeadline([up, up])).toBe("All 2 apps up to date.");
    expect(lifecycleHeadline([up, { you: false, tone: "accent" }])).toBe("1 update on the way, nothing needs you.");
    expect(lifecycleHeadline([{ you: true }, { you: true }, up])).toBe("2 apps need you.");
  });
  it("lists merges across repos, newest first", () => {
    const rs = [{ name: "a", merged: [{ number: 1, merged_at: 5 }] },
                { name: "b", merged: [{ number: 2, merged_at: 9 }, { number: 3, merged_at: 1 }] }];
    expect(recentMerges(rs, 2).map((m) => `${m.repo}#${m.number}`)).toEqual(["b#2", "a#1"]);
  });
  it("draws only safe links", () => {
    expect(safeHref("https://github.com/x")).toBe("https://github.com/x");
    expect(safeHref("http://example.com")).toBeUndefined();
    expect(safeHref("javascript:alert(1)")).toBeUndefined();
    expect(safeHref(null)).toBeUndefined();
    expect(safeHttpHref("https://example.com")).toBe("https://example.com");
    expect(safeHttpHref("http://192.0.2.5:3000/")).toBe("http://192.0.2.5:3000/");
    expect(safeHttpHref("javascript:alert(1)")).toBeUndefined();
    expect(safeHashHref("#/hosts")).toBe("#/hosts");
    expect(safeHashHref("#")).toBe("#");
    expect(safeHashHref("javascript:alert(1)")).toBeUndefined();
    expect(safeHashHref("https://evil.example/")).toBeUndefined();
  });
});

describe("jobs", () => {
  it("says how long a run took", () => {
    expect(took(0, 42)).toBe("42s");
    expect(took(0, 754)).toBe("12m");
    expect(took(0, 3840)).toBe("1h 4m");
    expect(took(null, 5)).toBe("–");
  });
  it("describes a job's state in one line", () => {
    expect(jobLine({ last: null, schedule: "Mondays 03:00" }, 0)).toBe("first run Mondays 03:00");
    const last = { finished: 1000, result: "ok" };
    expect(jobLine({ last, status: "ok", max_age: 60 }, 1240)).toBe("passed 4m ago");
    expect(jobLine({ last: { ...last, result: "failed" }, status: "failed" }, 1000)).toBe("failed just now");
    expect(jobLine({ last, status: "late", max_age: 691200 }, 1000 + 9 * 86400))
      .toBe("last ran 9d ago, past its 8d limit");
  });
  it("finds the next run of a weekly schedule, skipping one already past", () => {
    // Thursday 2026-10-29 12:00 local.
    const thu = new Date(2026, 9, 29, 12, 0).getTime() / 1000;
    expect(nextRun("Mondays 03:00", thu)).toMatch(/Nov 2, 03:00$/);
    expect(nextRun("Thursdays 03:00", thu)).toMatch(/Nov 5, 03:00$/);
    expect(nextRun("every 5 minutes", thu)).toBeNull();
    expect(scheduleDay("Tuesdays 03:00")).toEqual({ day: 2, time: "03:00" });
    expect(scheduleDay("after each merge")).toBeNull();
  });
  it("says how the last run went, counting what it covered", () => {
    expect(jobResult({ last: null, schedule: "Mondays 03:00" }, 0)).toBe("Has not run yet. First run: Mondays 03:00.");
    const items = [{ result: "ok" }, { result: "ok" }, { result: "skipped" }];
    const job = { status: "ok", last: { result: "ok", started: 0, finished: 754, summary: "2 patched", items } };
    expect(jobResult(job, 754 + 3600)).toBe("Passed 1h ago, took 12m: 2 of 3 done, 1 skipped.");
    const bare = { status: "late", max_age: 86400, last: { ...job.last, result: "failed", items: [] } };
    expect(jobResult(bare, 754 + 2 * 86400)).toBe("Failed 2d ago, and is overdue (limit 1d), took 12m: 2 patched.");
  });
});

describe("sites", () => {
  it("names a site by its configured name, else its id", () => {
    expect(siteName({ home: "Home" }, "home")).toBe("Home");
    expect(siteName({}, "cabin")).toBe("cabin");
  });
  it("says how many sites only when there is more than one", () => {
    expect(acrossSites(1)).toBe("");
    expect(acrossSites(2)).toBe(" across both sites");
    expect(acrossSites(5)).toBe(" across 5 sites");
  });
  it("orders any number of sites, unknown ones last", () => {
    const checks = [c("z", "up", { site: "x" }), c("a", "up", { site: "c" }), c("b", "up", { site: "a" })];
    expect(ringOrder(checks, ["a", "b", "c"]).map((x) => x.site)).toEqual(["a", "c", "x"]);
  });
});

describe("alerts text", () => {
  it("turns validation errors into words", () => {
    expect(errorText("sign in first")).toBe("sign in first");
    expect(errorText([{ loc: ["body", "chat_id"], msg: "String should match pattern" }]))
      .toMatch(/^A chat ID is a number/);
    expect(errorText([{ loc: ["body", "other"], msg: "Field required" }])).toBe("Field required");
    expect(errorText(undefined)).toBe("");
  });
  it("says who pages, and when nobody does", () => {
    expect(pagingSentence({ sender: "argus", ready: true }, 3)).toMatch(/Argus sends it to Telegram/);
    expect(pagingSentence({ sender: "argus", ready: false }, 1)).toMatch(/^1 check is marked pages, but nothing sends/);
    expect(pagingSentence({ sender: "prometheus", ready: true }, 2)).toMatch(/Prometheus and Alertmanager/);
  });
  it("says plainly when nothing watches Argus", () => {
    expect(watcherSentence({ watched: null, sender: "argus" })).toMatch(/^Nothing watches Argus/);
    expect(watcherSentence({ watched: "hosts" })).toMatch(/^Hosts watch Argus/);
    expect(watcherSentence({ watched: "url" })).toMatch(/outside service/);
    expect(watcherSentence({ watched: "prometheus" })).toMatch(/ArgusDown/);
  });
});

describe("hosts", () => {
  it("formats sizes", () => {
    expect(bytes(512)).toBe("512 B");
    expect(bytes(1.8 * 1024 ** 3)).toBe("1.8 GB");
    expect(bytes(29895020544)).toBe("28 GB");
  });

  it("tones disks like the server pages them", () => {
    expect(diskTone({ total: 100, used: 50 })).toBe("up");
    expect(diskTone({ total: 100, used: 85 })).toBe("failing");
    expect(diskTone({ total: 100, used: 91 })).toBe("down");
  });

  it("puts troubled containers first", () => {
    const list = [{ name: "b", state: "running" }, { name: "a", state: "running", health: "unhealthy" },
                  { name: "c", state: "exited" }];
    expect(sortContainers(list).map((c) => c.name)).toEqual(["a", "c", "b"]);
    expect(sortContainers(list, ["c"]).map((c) => c.name)).toEqual(["a", "b", "c"]);
  });

  it("names a guest's host the way Argus will", () => {
    expect(guestHostName("haos15.0")).toBe("haos15");
    expect(guestHostName("Site_B Monitoring")).toBe("site-b-monitoring");
  });

  it("does not count an ignored container as trouble", () => {
    const report = { containers: [{ name: "app", state: "running" }, { name: "smoke", state: "exited" }] };
    expect(hostSentence({ status: "ok", report })).toBe("2 containers, 1 not running well.");
    expect(hostSentence({ status: "ok", report, ignored: ["smoke"] })).toBe("2 containers, all running.");
  });

  it("sums a host up in one sentence", () => {
    expect(hostSentence({ status: "waiting" })).toBe("Enrolled; waiting for its first report.");
    expect(hostSentence({ status: "ok", report: {
      containers: [{ name: "a", state: "running" }, { name: "b", state: "exited" }],
      disks: [{ total: 100, used: 40 }, { total: 100, used: 91 }],
      failed_units: [], updates: { pending: 3, security: 1 }, reboot_required: true,
    } })).toBe("2 containers, 1 not running well, 2 disks, fullest 91% used, 3 updates waiting (1 security), needs a reboot.");
    expect(hostSentence({ status: "ok", report: { containers: null, disks: [{ total: 10, used: 1 }] } }))
      .toBe("Disk 10% used.");
  });
});

describe("backupLabel", () => {
  it("names the guest, its server and how old its backup is", () => {
    const b = { vmid: 110, name: "deals-lab", type: "qemu", server: "butts-lab", at: 1000 };
    expect(backupLabel(b, 1000 + 2 * 86400)).toBe(`VM 110 deals-lab on butts-lab, backed up ${agoText(2 * 86400)}`);
    expect(backupLabel({ ...b, type: "lxc", vmid: 105, at: null })).toBe("CT 105 deals-lab on butts-lab, no backup yet");
  });
});

describe("the hosts list", () => {
  const ok = { name: "web", status: "ok", report: { os: "Debian GNU/Linux 13 (trixie)", disks: [] }, address: "10.0.0.5" };
  it("says what needs a look, worst first", () => {
    expect(attention(ok)).toEqual([]);
    expect(attention({ ...ok, ignored: ["smoke"], report: {
      containers: [{ name: "a", state: "exited" }, { name: "smoke", state: "exited" }],
      disks: [{ mount: "/", total: 100, used: 96 }], updates: { pending: 47, security: 3 }, reboot_required: true } }))
      .toEqual([["down", "1 container down"], ["down", "/ 96% full"], ["failing", "47 updates, 3 security"], ["failing", "needs a reboot"]]);
    expect(attention({ status: "waiting" })).toEqual([["unknown", "waiting for its first report"]]);
    // An exploited or critical fix is the first thing worth a look (decision 22).
    expect(attention({ ...ok, patching: { urgent: { pending: [{ name: "openssl", cves: [] }] } } }))
      .toEqual([["down", "1 urgent security fix"]]);
  });
  it("puts each guest under its Proxmox server", () => {
    const pve = { name: "butts-infra", report: { proxmox: { guests: [
      { vmid: 104, name: "couchdb", type: "qemu" }, { vmid: 105, name: "homepage", type: "lxc" }] } } };
    const couch = { name: "couchdb", report: {} };
    const rows = hostTree([pve, couch, ok]);
    expect(rows.map((r) => r.host.name)).toEqual(["butts-infra", "web"]);
    expect(rows[0].guests.map((g) => g.host?.name ?? null)).toEqual(["couchdb", null]);
  });
  it("names the patch window and what a host is", () => {
    expect(patchLabel({ patching: { plan: { enabled: true, day: 1, time: "03:00" } } })).toEqual(["up", "Tue 03:00"]);
    expect(patchLabel({ patching: { plan: { enabled: false } } })).toEqual(["unknown", "not set"]);
    expect(hostSub(ok)).toBe("Debian 13 · 10.0.0.5");
    expect(hostSub(ok, { type: "lxc", vmid: 105 })).toBe("CT 105 · Debian 13 · 10.0.0.5");
  });
});

describe("install help", () => {
  it("explains the failures seen in the wild", () => {
    expect(installHelp("sh: install: not found", { type: "qemu" }).title).toBe("This guest is an appliance");
    const agent = installHelp("No QEMU guest agent configured\nexit status 255", { type: "qemu" });
    expect(agent.manual).toBe(true);
    expect(agent.steps.join(" ")).toContain("Shut the VM down");
    expect(installHelp("curl: (7) Failed to connect", { type: "lxc" }).title).toBe("The guest could not reach Argus");
    expect(installHelp("something odd").title).toBe("Adding Argus failed");
  });
});

describe("a Proxmox server's safety net", () => {
  it("counts guests backed up recently, and those that need none", () => {
    const now = 1_000_000;
    const host = { ignored: ["nobackup:100"], report: { proxmox: { guests: [
      { vmid: 100, name: "ollama" }, { vmid: 101, name: "web", backup: { at: now - 2 * 86400 } },
      { vmid: 102, name: "old", backup: { at: now - 9 * 86400 } }] } } };
    expect(guestsNet(host, 8, now).map((g) => [g.name, g.ok])).toEqual([["ollama", true], ["web", true], ["old", false]]);
  });
});

describe("failed units", () => {
  it("leaves out the ones the owner ignored", () => {
    const host = { status: "ok", ignored: ["unit:motd-news.service"], report: { failed_units: ["motd-news.service", "sep5.service"] } };
    expect(failedUnits(host)).toEqual(["sep5.service"]);
    expect(attention(host)).toEqual([["down", "1 failed unit"]]);
  });
});

describe("a companion out of date", () => {
  it("is not a host problem: Settings lists it", () => {
    expect(attention({ status: "ok", companion_stale: true, report: {} })).toEqual([]);
  });
});

describe("a quiet host's page", () => {
  it("shows only its last report", () => {
    expect(lastSeenOnly({ status: "quiet" })).toBe(true);
    expect(lastSeenOnly({ status: "ok", refused: { why: "x" } })).toBe(true);
    expect(lastSeenOnly({ status: "ok" })).toBe(false);
  });
  it("colours a guest by its own companion, not the server's last report", () => {
    const server = { status: "quiet", report: {} };
    expect(guestTone(server, { status: "quiet", report: {} })).toBe("down");
    expect(guestTone({ status: "ok", report: {} }, { status: "ok", report: {} })).toBe("up");
    expect(guestTone(server, null)).toBe("unknown");
    expect(guestTone({ status: "ok", report: {} }, null)).toBe("hollow");
  });
});

describe("companionsSummary", () => {
  const row = (name, current, version = "1.4.1", why = "") => ({ name, current, version, why, reinstall: false });
  it("says all are up to date, on one version", () => {
    expect(companionsSummary([row("a", true), row("b", true)])).toEqual({ ok: true, behind: [], line: "All 2 up to date, on 1.4.1." });
  });
  it("lists only the ones behind", () => {
    const s = companionsSummary([row("a", true), row("b", false, "1.4.0", "updating itself")]);
    expect(s.line).toBe("1 of 2 up to date. Each updates itself a few minutes after Argus does.");
    expect(s.behind.map((r) => r.name)).toEqual(["b"]);
  });
  it("gives no verdict on a development build", () => {
    expect(companionsSummary([row("a", null), row("b", null, "1.4.0")]).line).toBe("2 companions, on 1.4.1, 1.4.0.");
  });
});

describe("tidyTitle", () => {
  it("names Dependabot merges and plain PR merges", () => {
    expect(tidyTitle("Merge pull request #14 from DevinMB/dependabot/pip/updates-2e49036dea")).toBe("a Dependabot update (#14)");
    expect(tidyTitle("Merge pull request #15 from DevinMB/harden/chromium-sandbox")).toBe("pull request #15");
    expect(tidyTitle("Bump httpx")).toBe("Bump httpx");
  });
});

describe("httpText", () => {
  it("says what happened and what to do, keeping the code", () => {
    expect(httpText(502)).toMatch(/^Argus did not answer \(HTTP 502\)\. It may be restarting/);
    expect(httpText(403)).toMatch(/sign in again/);
    expect(httpText(418)).toBe("The request failed (HTTP 418).");
  });
});

describe("checks of one port, and where a check runs", () => {
  const c = (name, kind, target, extra = {}) => ({ name, kind, target, severity: "warning", ...extra });
  it("sees an HTTP path and a TCP check of one port as one", () => {
    expect(endpoint(c("a", "http", "http://192.168.1.250:5984/_up"))).toBe("192.168.1.250:5984");
    expect(endpoint(c("b", "tcp", "192.168.1.250:5984"))).toBe("192.168.1.250:5984");
    expect(endpoint(c("c", "tcp", "127.0.0.1:8787", { companion: "atlas-lab" }))).toBe("companion:atlas-lab:8787");
    expect(endpoint(c("d", "ping", "10.0.0.1"))).toBe(null);
  });
  it("keeps the check that alerts, then HTTP, then the one with a path", () => {
    const sets = duplicates([c("couchdb", "tcp", "192.168.1.250:5984"), c("couchdb-250", "http", "http://192.168.1.250:5984/_up"),
      c("grafana", "http", "http://10.0.0.20:3000/"), c("grafana-b", "http", "http://10.0.0.20:3000/api/health"),
      c("solo", "http", "http://10.0.0.9/")]);
    expect(sets.map((s) => s.map((x) => x.name))).toEqual([["couchdb-250", "couchdb"], ["grafana-b", "grafana"]]);
    const alerting = duplicates([c("t", "tcp", "10.0.0.5:80", { severity: "critical" }), c("h", "http", "http://10.0.0.5/x")]);
    expect(alerting[0][0].name).toBe("t");
    expect(() => duplicates([c("bad1", "http", "not a url"), c("bad2", "http", "http://10.0.0.5/")])).not.toThrow();
  });
  it("places a check on its host, a website, or another device", () => {
    const hosts = [{ name: "slayerz-lab", address: "192.168.1.250" }];
    expect(placeOf(c("a", "tcp", "192.168.1.250:5984"), hosts)).toBe("slayerz-lab");
    expect(placeOf(c("b", "http", "https://shop.example/"), hosts)).toBe("Websites");
    expect(placeOf(c("c", "http", "http://192.168.10.5:8123/"), hosts)).toBe("Other devices");
    expect(placeOf(c("d", "tcp", "127.0.0.1:8787", { companion: "atlas-lab" }), hosts)).toBe("atlas-lab");
  });
  it("finds every check tied to a host for removal", () => {
    const host = { name: "shop-vm", address: "10.0.0.25" };
    const checks = [
      c("shop-vm", "http", "https://shop.example/"),
      c("shop-lan", "http", "http://10.0.0.25:8080/"),
      c("shop-local", "tcp", "127.0.0.1:9000", { companion: "shop-vm" }),
      c("other", "http", "http://10.0.0.26:8080/"),
    ];
    expect(hostChecks(host, checks).map((x) => x.name)).toEqual(["shop-vm", "shop-lan", "shop-local"]);
    expect(hostChecks(null, checks)).toEqual([]);
  });
});

describe("machineOf", () => {
  it("puts a guest under its Proxmox server and a lone host under itself", () => {
    const hosts = [
      { name: "butts-lab", report: { proxmox: { guests: [{ name: "mars-b", vmid: 108 }] } } },
      { name: "mars-b", report: {} },
      { name: "slayerz-lab", report: {} },
    ];
    expect(machineOf(hosts)).toEqual({ "butts-lab": "butts-lab", "mars-b": "butts-lab", "slayerz-lab": "slayerz-lab" });
  });
});

describe("advisoryUrl", () => {
  it("links each advisory and CVE to its distro's own page", () => {
    expect(advisoryUrl("RLSA-2026:1234", "Rocky Linux 9.8")).toBe("https://errata.rockylinux.org/RLSA-2026:1234");
    expect(advisoryUrl("DSA-6012-1", "Debian GNU/Linux 13")).toBe("https://security-tracker.debian.org/tracker/DSA-6012-1");
    expect(advisoryUrl("CVE-2026-1001", "Debian GNU/Linux 13")).toBe("https://security-tracker.debian.org/tracker/CVE-2026-1001");
    expect(advisoryUrl("CVE-2026-1001", "Ubuntu 24.04.5 LTS")).toBe("https://ubuntu.com/security/CVE-2026-1001");
    expect(advisoryUrl("USN-7000-1", "Ubuntu 24.04.5 LTS")).toBe("https://ubuntu.com/security/notices/USN-7000-1");
    expect(advisoryUrl("DLA-4012-1", "Debian GNU/Linux 12")).toBe("https://security-tracker.debian.org/tracker/DLA-4012-1");
    expect(advisoryUrl("CVE-2026-1001/../x", "Debian GNU/Linux 13")).toBe(null);
    expect(advisoryUrl("RLSA-2026:1234?x=1", "Rocky Linux 9.8")).toBe(null);
    expect(advisoryUrl("whatever", "x")).toBe(null);
  });
});

describe("cvss", () => {
  it("names the band CVSS uses and reserves red for critical", () => {
    expect(cvss(9.8)).toMatchObject({ label: "9.8 critical", tone: "down" });
    expect(cvss(7)).toMatchObject({ label: "7.0 high", tone: "failing" });
    expect(cvss(5.3)).toMatchObject({ label: "5.3 medium", tone: "quiet" });
    expect(cvss(2.1)).toMatchObject({ label: "2.1 low", tone: "quiet" });
    expect(cvss(undefined)).toBeNull();
  });
  it("labels CVE attack vectors and pending update schedule", () => {
    expect(attackVectorLabel("network")).toMatchObject({ label: "remote", remote: true });
    expect(attackVectorLabel("local")).toMatchObject({ label: "local", remote: false });
    expect(attackVectorLabel("adjacent")).toMatchObject({ label: "LAN", remote: false });
    expect(attackVectorLabel("")).toBeNull();
    expect(updatesScheduleNote({
      report: { updates: { pending: 4 } },
      patching: { plan: { enabled: true, day: 3, time: "03:00" }, urgent: { pending: [] } },
    })).toBe("Scheduled for its next patch window (Thu 03:00).");
    expect(updatesScheduleNote({
      report: { updates: { pending: 4 } },
      patching: { plan: { enabled: true, day: 3, time: "03:00" }, urgent: { pending: [{ name: "nginx" }] } },
    })).toBeNull();
  });
});

it("a host whose reports Argus refuses is not called quiet", () => {
  const host = { status: "quiet", age: 900, report: {}, refused: { since: 1, why: "disks: bad", for: 900 } };
  expect(attention(host)).toEqual([["down", "report refused"]]);
  expect(hostStatus(host)).toEqual(["down", "report refused"]);
  // Still inside the quiet limit: the old report shows, and the dot is already red.
  expect(hostTone({ ...host, status: "ok" })).toBe("down");
  expect(hostStatus({ status: "quiet", age: 900 })).toEqual(["down", "gone quiet"]);
});

it("hosts with security updates are ticked for patching, when they can be patched", () => {
  const h = (name, pending, security, more = {}) => ({
    name, status: "ok", report: { updates: { pending, security }, ...more.report },
    patching: { plan: {}, safety: { ok: true }, runs: [], ...more.patching }, ...more.host });
  const rows = updatesWaiting([
    h("zeta", 3, 0), h("nas", 4, 3), h("clean", 0, 0),
    h("bare", 2, 2, { patching: { safety: { ok: false } } }),
    h("other", 2, 1, { patching: { plan: { elsewhere: true } } }),
    h("look", 5, 5, { host: { read_only: true } }),
    h("pve", 9, 4, { report: { proxmox: { guests: [] } } }),
    h("busy", 1, 1, { patching: { runs: [{ result: "running" }] } }),
    h("queued", 1, 1, { patching: { requested: true } }),
  ]);
  expect(rows.map((r) => r.name)).toEqual(["bare", "busy", "look", "nas", "other", "pve", "queued", "zeta"]);
  expect(Object.fromEntries(rows.filter((r) => r.why).map((r) => [r.name, r.why]))).toEqual({
    bare: "no recent backup", look: "monitoring only", other: "patched by something else" });
  expect(rows.find((r) => r.name === "busy").state).toBe("patching now");
  expect(rows.find((r) => r.name === "queued").state).toBe("waiting its turn");
  // Not the Proxmox server, not one already on its way, not one without security updates.
  expect(pickedByDefault(rows)).toEqual(["nas"]);
});

it("explains why single-host Patch now will be refused before it is pressed", () => {
  expect(patchNowBlocker({ plan: {}, safety: { ok: true, net: "a recent backup" } })).toBeNull();
  expect(patchNowBlocker({ plan: { elsewhere: true }, safety: { ok: false } })).toBeNull();
  expect(patchNowBlocker({ plan: {}, safety: { ok: false, backup: "", net: "none: link a backup" } })).toBe("no recent backup");
  expect(patchNowBlocker({
    plan: { backup: "job:bak" },
    safety: { ok: false, backup: "job:bak", net: "its backup is 12 days old (limit 8)" },
  })).toBe("its backup is 12 days old (limit 8)");
});

describe("filterHostTree", () => {
  const hosts = [
    { name: "pve", status: "ok", address: "10.0.0.6", report: { proxmox: { guests: [
      { vmid: 101, name: "vault", type: "lxc", status: "running" },
      { vmid: 102, name: "media", type: "qemu", status: "running" },
    ] } } },
    { name: "vault", status: "ok", address: "10.0.0.10", report: { updates: { pending: 3, security: 1 }, containers: [{ name: "vaultwarden", project: "vw" }] } },
    { name: "media", status: "quiet", address: "10.0.0.11", stacks: [{ name: "jellyfin", path: "sites/media/jellyfin" }] },
    { name: "edge", status: "ok", address: "10.0.1.250", report: { containers: [{ name: "mars-console", project: "mars" }] }, adoptable: [{ project: "mars" }] },
  ];
  const tree = hostTree(hosts);

  it("searches across host names, addresses, stacks and containers while keeping parent server", () => {
    const byContainer = filterHostTree(tree, { q: "vaultwarden" });
    expect(byContainer).toHaveLength(1);
    expect(byContainer[0].host.name).toBe("pve");
    expect(byContainer[0].guests.map((g) => g.host.name)).toEqual(["vault"]);
    expect(filterHostTree(tree, { q: "10.0.1.250" }).map((r) => r.host.name)).toEqual(["edge"]);
  });

  it("filters by attention, updates and deploys", () => {
    expect(filterHostTree(tree, { filter: "attention" })[0].guests.map((g) => g.host.name)).toEqual(["vault", "media"]);
    expect(filterHostTree(tree, { filter: "updates" })[0].guests.map((g) => g.host.name)).toEqual(["vault"]);
    expect(filterHostTree(tree, { filter: "deploys" }).map((r) => r.host.name)).toEqual(["pve", "edge"]);
  });
});

describe("overview whole-homelab attention and summaries", () => {
  const upSum = { total: 5, up: 5, failing: 0, down: 0, unknown: 0, paused: 0 };
  const companions = [
    { name: "pve1", status: "ok", patching: { urgent: { pending: [{ name: "openssl", cves: [{ id: "CVE-2026-0001", why: "exploited", score: 9.8 }] }] }, runs: [] }, stacks: [] },
    { name: "frame-lab", status: "ok", patching: { runs: [] }, stacks: [{ name: "framehub", path: "sites/frame-lab/framehub", status: "failed", detail: "read-only" }] },
    { name: "clean", status: "ok", patching: { runs: [] }, stacks: [{ name: "app", path: "sites/clean/app", status: "deployed" }] },
  ];

  it("flags urgent CVEs and failed deploys on the Overview attention list and Hosts badge", () => {
    expect(companions.filter(hostNeedsAction).map((h) => h.name)).toEqual(["pve1", "frame-lab"]);
    const issues = overviewIssues({ checks: [c("web", "up")], companions });
    expect(issues.map((i) => [i.kind, i.title])).toEqual([["security", "pve1"], ["deploy", "framehub on frame-lab"]]);
    expect(issues[0].detail).toBe("1 urgent security fix waiting (openssl)");
    expect(issues[0].href).toBe("#/hosts?host=pve1&tab=patching");
    expect(issues[1].href).toBe("#/hosts?host=frame-lab&tab=deploys");
  });

  it("gives an honest headline when checks are up but CVEs or deploys need attention", () => {
    const cveOnly = overviewIssues({ checks: [c("web", "up")], companions: [companions[0]] });
    expect(overviewHeadline(upSum, upSum, cveOnly)).toBe("Checks are up, 1 host has an urgent security fix.");
    const both = overviewIssues({ checks: [c("web", "up")], companions });
    expect(overviewHeadline(upSum, upSum, both)).toBe("Checks are up, 2 other items need a look.");
    expect(overviewHeadline(upSum, upSum, [])).toBe("All quiet.");
  });

  it("summarizes hosts and updates for the Overview pillar meters", () => {
    const hs = hostsSummary(companions);
    expect(hs).toEqual({ total: 3, ok: 1, tone: "down", sub: "1 urgent security", href: "#/hosts?view=patching" });
    const us = updatesSummary({ repos: [{ name: "app", main: { sha: "abc1234", status: "success" }, updates: [], track: [{ key: "deploy", status: "done" }] }] });
    expect(us).toEqual({ total: 1, ok: 1, tone: "up", sub: "all up to date", href: "#/updates" });
  });
});

describe("the eye's gaze", () => {
  it("looks along a tick's angle, further sideways than up and down", () => {
    const right = gazeAt(0);
    expect(right.x).toBeCloseTo(GAZE_REACH.x);
    expect(right.y).toBeCloseTo(0);
    const up = gazeAt(-Math.PI / 2); // the tick at twelve o'clock
    expect(up.x).toBeCloseTo(0);
    expect(up.y).toBeCloseTo(-GAZE_REACH.y);
    expect(gazeAt(Math.PI, 0.5).x).toBeCloseTo(-GAZE_REACH.x / 2);
  });

  it("wanders within reach, and sometimes looks straight ahead", () => {
    expect(wanderGaze(() => 0.1)).toEqual({ x: 0, y: 0 });
    for (let i = 0; i < 200; i++) {
      const { x, y } = wanderGaze(Math.random);
      expect((x / GAZE_REACH.x) ** 2 + (y / GAZE_REACH.y) ** 2).toBeLessThanOrEqual(1 + 1e-9);
    }
  });
});

describe("Apps security alert helpers", () => {
  it("reserves colored alert pills for actionable alerts and shows neutral unfixed pills otherwise", () => {
    // Unfixed medium (atlas / pillow==13.0.0) -> neutral "1 unfixed"
    expect(alertSummary([{ severity: "medium", fixed_in: null, actionable: false }])).toEqual({
      kind: "unfixed", count: 1, severity: null, label: "1 unfixed",
    });
    // Actionable alerts -> colored "N alert(s)" using worst actionable severity
    expect(alertSummary([
      { severity: "high", fixed_in: null, actionable: false },
      { severity: "medium", fixed_in: "13.1.0", actionable: true },
    ])).toEqual({
      kind: "actionable", count: 1, severity: "medium", label: "1 alert",
    });
    expect(alertSummary([
      { severity: "critical", fixed_in: null, actionable: true },
      { severity: "medium", fixed_in: "13.1.0", actionable: true },
    ])).toEqual({
      kind: "actionable", count: 2, severity: "critical", label: "2 alerts",
    });
    // Auto-merging PR already running for a fixed alert -> no chip
    expect(alertSummary([{ severity: "medium", fixed_in: "13.1.0", actionable: false }])).toBeNull();
    // All muted / none -> no chip
    expect(alertSummary([])).toBeNull();
  });

  it("renders inline status chips for open PRs, fixed_in, and unfixed advisories", () => {
    expect(alertStatusChip({ fixed_in: null, pr: null })).toEqual({
      text: "no fix yet", className: "chip chip-unfixed", url: null,
    });
    expect(alertStatusChip({ fixed_in: "13.1.0", pr: null })).toEqual({
      text: "fixed in 13.1.0", className: "chip", url: null,
    });
    expect(alertStatusChip({
      fixed_in: "13.1.0",
      pr: { number: 45, url: "https://github.com/o/r/pull/45", waits_for_you: false, ci: "running" },
    })).toEqual({
      text: "PR #45 running", className: "chip chip-link ci-running", url: "https://github.com/o/r/pull/45",
    });
    expect(alertStatusChip({
      fixed_in: "13.1.0",
      pr: { number: 45, url: "https://github.com/o/r/pull/45", waits_for_you: true, ci: "success" },
    }).text).toBe("PR #45 waits for you");
    expect(alertStatusChip({
      fixed_in: "13.1.0",
      pr: { number: 45, url: "https://github.com/o/r/pull/45", waits_for_you: false, ci: "failure" },
    }).text).toBe("PR #45 failed CI");
  });

  it("formats mute return labels and returned banners cleanly", () => {
    const now = 1_800_000_000;
    expect(muteReturnLabel({ mode: "until_fix" }, now)).toBe("Returns when a fix ships");
    expect(muteReturnLabel({ mode: "for_30d", until: now + 24 * 86400 }, now)).toBe("Returns in 24d");
    expect(muteReturnLabel({ mode: "for_30d", until: now + 5 * 3600 }, now)).toBe("Returns in 5h");
    expect(muteReturnLabel({ mode: "until_unmuted" }, now)).toBe("Until unmuted");

    expect(returnedText({ reason: "fixed in 13.1.0", note: "atlas does not use ImageMath" }))
      .toBe("Returned: fixed in 13.1.0. Your note: “atlas does not use ImageMath.”");
    expect(returnedText({ reason: "30-day mute ended", note: "" }))
      .toBe("Returned: 30-day mute ended.");
  });
});

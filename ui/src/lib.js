// Pure helpers for the Argus UI. No DOM, so they are unit-tested (lib.test.js).

// Paused: its owner knows it is down; grey, never counted as a problem.
export const STATUSES = ["down", "failing", "unknown", "paused", "up"];
const RANK = Object.fromEntries(STATUSES.map((s, i) => [s, i]));

// Site display names come from argus.yml (via /api/info), never from the code.
export function siteName(sites, s) {
  return sites?.[s] ?? s;
}

// "across both sites", "across 4 sites"; nothing when there is only one.
export function acrossSites(n) {
  return n < 2 ? "" : n === 2 ? " across both sites" : ` across ${n} sites`;
}

export function summarize(checks) {
  const out = { total: checks.length, up: 0, failing: 0, down: 0, unknown: 0, paused: 0 };
  for (const c of checks) out[c.status in out ? c.status : "unknown"] += 1;
  return out;
}

// Worst first, then by name: what needs attention is always at the top.
export function byStatus(a, b) {
  return (RANK[a.status] ?? 2) - (RANK[b.status] ?? 2) || a.name.localeCompare(b.name);
}

// Groups in the order argus.yml lists them (the API keeps it); checks inside
// worst first.
export function groupChecks(checks) {
  const groups = new Map();
  for (const c of checks) {
    if (!groups.has(c.group)) groups.set(c.group, []);
    groups.get(c.group).push(c);
  }
  return [...groups.entries()].map(([group, list]) => [group, [...list].sort(byStatus)]);
}

// The ring: sites in their configured order, each by group (config order) and
// name, so each site is one unbroken arc and a tick never moves between refreshes.
export function ringOrder(checks, siteOrder = []) {
  const siteRank = Object.fromEntries(siteOrder.map((s, i) => [s, i]));
  const groupRank = new Map();
  for (const c of checks) if (!groupRank.has(c.group)) groupRank.set(c.group, groupRank.size);
  return [...checks].sort(
    (a, b) =>
      (siteRank[a.site] ?? siteOrder.length) - (siteRank[b.site] ?? siteOrder.length) ||
      groupRank.get(a.group) - groupRank.get(b.group) ||
      a.name.localeCompare(b.name),
  );
}

// Exposure is a tag, not a group: a target on a domain name is reached from
// the internet (through a Cloudflare tunnel); LAN services are addressed by IP.
export function isPublic(check) {
  if (check.kind !== "http") return false;
  try {
    const host = new URL(check.target).hostname;
    return !/^[\d.]+$/.test(host) && !host.includes(":") && host.includes(".");
  } catch {
    return false;
  }
}

// Everything a tile shows, as one lowercase string to search: name, target,
// group and each tag (kind, "pages", "public", "site B" and the site's name).
export function searchText(check, sites) {
  return [
    check.name, check.target, check.group, check.kind, check.severity,
    check.severity === "critical" && "pages alerts",
    isPublic(check) && "public",
    `site ${check.site}`, siteName(sites, check.site),
  ].filter(Boolean).join(" ").toLowerCase();
}

export function filterChecks(checks, { status = "all", site = "all", q = "", sites } = {}) {
  const needle = q.trim().toLowerCase();
  return checks.filter(
    (c) =>
      (status === "all" ||
        (status === "problems" ? c.status === "down" || c.status === "failing" : c.status === status)) &&
      (site === "all" || c.site === site) &&
      (!needle || searchText(c, sites).includes(needle)),
  );
}

// "12s", "4m", "3h", "2d". Null-safe; negative clock skew reads as "now".
export function ago(seconds) {
  if (seconds == null || Number.isNaN(seconds)) return "never";
  const s = Math.max(0, Math.round(seconds));
  if (s < 5) return "now";
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m`;
  if (s < 86400) return `${Math.floor(s / 3600)}h`;
  return `${Math.floor(s / 86400)}d`;
}

// "a", "a and b", "a, b and c".
export function joinList(items) {
  if (items.length <= 1) return items.join("");
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

// "just now" / "4m ago", for sentences.
export function agoText(seconds) {
  const a = ago(seconds);
  return a === "now" ? "just now" : a === "never" ? "never" : `${a} ago`;
}

export function ms(seconds) {
  if (seconds == null) return "–";
  return seconds < 1 ? `${Math.round(seconds * 1000)} ms` : `${seconds.toFixed(1)} s`;
}

export function stamp(ts) {
  if (!ts) return "–";
  return new Date(ts * 1000).toLocaleString(undefined, {
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

// Never claim "all up" while checks are still waiting for a first result.
// alerting: the same summary for only the checks that alert you. A down check
// you chose to keep on the dashboard is worth a look, not an alarm.
export function headline(s, alerting) {
  if (!s.total) return "Nothing watched yet.";
  if (s.down && alerting && !alerting.down) return s.down === 1 ? "One check is down." : `${s.down} checks are down.`;
  if (s.down) return "Something is down.";
  if (s.failing) return "Something is wobbling.";
  if (s.unknown) return "Starting up.";
  return "All quiet.";
}

export function siteNote(s) {
  if (s.down) return `${s.down} down`;
  if (s.failing) return `${s.failing} failing`;
  if (s.unknown) return `${s.unknown} waiting`;
  if (s.paused) return `${s.paused} paused`;
  return "all up";
}

// ---- the app pipeline (Updates view, tracks) ----

export const GATE = "github-actions[bot]"; // the Dependabot merge gate merges as this
// Merged by a bot: the gate, or Dependabot's own auto-merge.
export const isAuto = (by) => by === GATE || by === "dependabot[bot]";
// Links in API data are drawn only when they point at the web over https.
export function safeHref(url) {
  return typeof url === "string" && /^https:\/\//.test(url) ? url : undefined;
}
// Owner-configured footer links may point to http or https services on the LAN.
export function safeHttpHref(url) {
  return typeof url === "string" && /^https?:\/\//.test(url) ? url : undefined;
}
// Internal hash navigation returned by API responses.
export function safeHashHref(url) {
  return typeof url === "string" && (url === "#" || url.startsWith("#/")) ? url : undefined;
}

// Jobs (decision 0017): runs that systemd starts and that report back here.
export const JOB_TONE = { ok: "up", failed: "down", late: "down", never: "failing" };

// "12m", "1h 4m": how long a run took.
export function took(started, finished) {
  if (started == null || finished == null) return "–";
  const s = Math.max(0, Math.round(finished - started));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  return m < 60 ? `${m}m` : `${Math.floor(m / 60)}h ${m % 60}m`;
}

// What a job's cell says under its name.
export function jobLine(job, now) {
  if (!job.last) return job.schedule ? `first run ${job.schedule}` : "no run reported yet";
  const when = agoText(now - job.last.finished);
  if (job.status === "late") return `last ran ${when}, past its ${ago(job.max_age)} limit`;
  return `${job.last.result === "ok" ? "passed" : "failed"} ${when}`;
}

// ---- life cycle: where each app is, in words (Updates view) ----

// The board's columns, in the order a change travels.
export const STAGES = [
  ["testing", "Testing", "An update PR is open and CI is checking it"],
  ["merging", "Merging", "Green PRs merge themselves; majors wait for you"],
  ["building", "Building", "main builds an image and Trivy scans it"],
  ["deploying", "Deploying", "The new tag goes out to its host"],
  ["live", "Live", "Running the newest change"],
];

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

// One app's place in the life cycle: the column it sits in, a tone, a short
// label and one sentence. What needs a person outranks what is moving, which
// outranks "up to date". `you` marks the ones that need the owner.
export function lifecycle(repo) {
  const steps = repo.track ?? [];
  const step = (k) => steps.find((s) => s.key === k);
  const ups = repo.updates ?? [];
  const red = ups.filter((u) => !u.waits_for_you && u.ci === "failure");
  const major = ups.filter((u) => u.waits_for_you);
  const green = ups.filter((u) => !u.waits_for_you && u.ci === "success");
  const testing = ups.filter((u) => !u.waits_for_you && (u.ci === "running" || u.ci === "none"));
  const more = (list) => (list.length > 1 ? ` (and ${list.length - 1} more)` : "");
  const deployedAt = steps.find((s) => s.key === "deployed" && s.status === "done")?.at ?? null;
  const out = (column, tone, label, sentence, url, you = false, where = "") =>
    ({ column, tone, label, sentence, url, you, deployedAt, where });

  const broken = steps.find((s) => s.status === "failed" && s.key !== "updates");
  if (broken) {
    const [column, label] = {
      built: ["building", "Build failed"],
      bumped: ["deploying", "Deploy stuck"],
      deployed: ["deploying", "Deploy failed"],
      healthy: ["live", "Down"],
    }[broken.key] ?? ["live", broken.title];
    return out(column, "down", label, broken.detail, broken.url, true);
  }
  const updates = step("updates");
  if (updates?.status === "failed" && !red.length) {
    return out("testing", "down", "Dependabot failing",
      `${updates.detail}. New versions are not being proposed until it is fixed.`, updates.url, true);
  }
  if (red.length) {
    return out("testing", "down", "Update failing CI",
      `${red[0].title} failed its checks, so it will not merge on its own${more(red)}.`, red[0].url, true);
  }
  if (major.length) {
    return out("merging", "failing", "Waits for you",
      `${major[0].title} is a major version: review it and merge${more(major)}.`, major[0].url, true);
  }
  if (repo.missing_dependabot?.length) {
    const gaps = repo.missing_dependabot.map((m) => `${m.ecosystem} (${m.directory})`).join(", ");
    return out("testing", "failing", "Not fully watched",
      `Dependabot does not watch ${gaps}.`, updates?.url, true);
  }
  const moving = steps.find((s) => s.status === "running" && s.key !== "updates");
  if (moving) {
    const [column, label] = {
      built: ["building", "Building"],
      bumped: ["deploying", "Deploying"],
      deployed: ["deploying", "Deploying"],
      healthy: ["live", "Checking health"],
    }[moving.key] ?? ["live", moving.title];
    // "Building 81a4f0c" says little: name the change being built.
    const detail = moving.key === "built" && repo.main?.title
      ? `Building: ${tidyTitle(repo.main.title)}` : moving.detail;
    return out(column, "accent", label, detail, moving.url);
  }
  if (testing.length) {
    return out("testing", "accent", "Testing update",
      `${testing[0].title}${more(testing)}: CI is running; it merges itself when green.`, testing[0].url);
  }
  if (green.length) {
    return out("merging", "accent", "Merging",
      `${green[0].title}${more(green)} passed CI; the gate merges it within minutes.`, green[0].url);
  }

  const main = repo.main;
  if (!main) {
    return out("live", "unknown", "Not tracked", `No CI runs on ${repo.branch ?? "main"}, so Argus cannot follow its changes.`);
  }
  const deployed = step("deployed");
  const healthy = step("healthy");
  const change = tidyTitle(main.title) || `sha-${main.sha}`;
  if (!deployed) {
    return repo.configured === false
      ? out("live", "up", "Up to date", `Built ${change}. Deployed outside Argus, so it is not followed further.`,
        undefined, false, "built")
      : out("live", "up", "Up to date", `Built ${change}. It ships inside another app, so it has no deploy of its own.`,
        undefined, false, "ships in another app");
  }
  if (deployed.status === "not_wired") {
    return out("live", "unknown", "Built, not deployed", `${change} is built; ${deployed.detail.toLowerCase()}.`);
  }
  const where = repo.stack?.host ? ` on ${repo.stack.host}` : "";
  if (healthy?.status === "paused") {
    return out("live", "paused", "Paused", `Live${where}. ${healthy.detail}, so it does not page.`);
  }
  const check = healthy?.status === "not_wired" ? " (no health check)" : "";
  return out("live", "up", "Up to date", `Live${where}${check}. Last change: ${change}.`, undefined, false,
    `live${where}${check}`);
}

// An HTTP failure in words: what happened and what to do, with the code kept for
// anyone who needs it (docs/VOICE.md: never only an HTTP code).
export function httpText(status) {
  if (status === 401) return "You are signed out (HTTP 401). Sign in and try again.";
  if (status === 403) return "Argus refused this (HTTP 403). Reload the page, sign in again and retry.";
  if (status === 404) return "Argus does not have this (HTTP 404). It may be on an older build: reload the page.";
  if (status >= 502 && status <= 504) return `Argus did not answer (HTTP ${status}). It may be restarting: try again in a minute.`;
  if (status >= 500) return `Argus hit an error (HTTP ${status}). Its log has the details: docker logs argus.`;
  return `The request failed (HTTP ${status}).`;
}

// GitHub's default merge titles say little ("Merge pull request #14 from
// owner/dependabot/pip/updates-2e49036dea"): say what they were.
export function tidyTitle(title = "") {
  const m = title.match(/^Merge pull request #(\d+) from \S+?\/(\S+)/);
  if (!m) return title;
  return m[2].startsWith("dependabot/") ? `a Dependabot update (#${m[1]})` : `pull request #${m[1]}`;
}

// The page's one-sentence answer: does anything need you, is anything moving.
export function lifecycleHeadline(states) {
  const you = states.filter((s) => s.you).length;
  const moving = states.filter((s) => !s.you && s.tone === "accent").length;
  if (you) return `${plural(you, "app needs", "apps need")} you.`;
  if (moving) return `${plural(moving, "update")} on the way, nothing needs you.`;
  return `All ${plural(states.length, "app")} up to date.`;
}

// The next time a weekday's clock time comes round (day 0 Sunday .. 6 Saturday),
// in the viewer's time zone, which for this homelab is the runs' own.
export function nextWeekday(day, now, hhmm = "00:00") {
  const [h, m] = hhmm.split(":").map(Number);
  const d = new Date(now * 1000);
  d.setDate(d.getDate() + ((day - d.getDay() + 7) % 7));
  d.setHours(h, m, 0, 0);
  if (d.getTime() <= now * 1000) d.setDate(d.getDate() + 7);
  return d;
}

export function dayText(d) {
  return d.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
}

// "Mondays 03:00" -> {day: 1, time: "03:00"}. Null for any other shape.
const DAYS = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
export function scheduleDay(schedule) {
  const m = /^([a-z]+?)s?\s+(\d\d:\d\d)$/.exec(schedule?.trim().toLowerCase() ?? "");
  const day = m ? DAYS.indexOf(m[1]) : -1;
  return day < 0 ? null : { day, time: m[2] };
}

// "Mondays 03:00" -> "Mon, Nov 2, 03:00", the next run. Null for any other shape.
export function nextRun(schedule, now) {
  const d = scheduleDay(schedule);
  return d && `${dayText(nextWeekday(d.day, now, d.time))}, ${d.time}`;
}

// A job's last run in one sentence anyone can read.
export function jobResult(job, now) {
  const last = job.last;
  if (!last) return job.schedule ? `Has not run yet. First run: ${job.schedule}.` : "Has not run yet.";
  const items = last.items ?? [];
  const n = (r) => items.filter((i) => i.result === r).length;
  let what = last.summary;
  if (items.length) {
    const parts = [`${n("ok")} of ${items.length} done`];
    if (n("failed")) parts.push(`${n("failed")} failed`);
    if (n("skipped")) parts.push(`${n("skipped")} skipped`);
    what = parts.join(", ");
  }
  const verdict = last.result === "ok" ? "Passed" : "Failed";
  const late = job.status === "late" ? `, and is overdue (limit ${ago(job.max_age)})` : "";
  return `${verdict} ${agoText(now - last.finished)}${late}, took ${took(last.started, last.finished)}${what ? `: ${what}` : ""}.`;
}

// Merged PRs across every repo, newest first: the page's "what happened" list.
export function recentMerges(repos = [], limit = 8) {
  return repos
    .flatMap((r) => r.merged.map((m) => ({ ...m, repo: r.name })))
    .sort((a, b) => b.merged_at - a.merged_at)
    .slice(0, limit);
}

// --- settings and alerts ---

// What the API's validation errors mean, per field, in words.
const FIELD_HELP = {
  telegram_token: "That does not look like a bot token. BotFather gives one like 123456789:AAE...",
  chat_id: "A chat ID is a number (negative for groups and channels) or @channelname.",
  link: "Use the address you open Argus at, starting with https:// or http://.",
  watch_url: "Paste the full ping URL, starting with https://.",
  password: "Use at least 10 characters.",
  new: "Use at least 10 characters.",
};

export function errorText(detail) {
  if (!detail) return "";
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    return [...new Set(detail.map((e) => FIELD_HELP[e.loc?.at(-1)] ?? e.msg))].join(" ");
  }
  return String(detail);
}

// One sentence on how paging works, for the Checks page.
export function pagingSentence(alerts, critical) {
  const marked = `${critical} ${critical === 1 ? "check is" : "checks are"} marked pages`;
  if (!alerts) return `${marked}.`;
  if (alerts.sender === "prometheus") {
    return `${marked}: if one goes down, Prometheus and Alertmanager send it on. The rest show here only.`;
  }
  if (!alerts.ready) {
    return `${marked}, but nothing sends alerts yet: set up Telegram on the Alerts page.`;
  }
  return `${marked}: if one goes down, Argus sends it to Telegram. The rest show here only.`;
}

export function watcherSentence(alerts) {
  switch (alerts?.watched) {
    case "hosts":
      return "Hosts watch Argus and message you through their own bot if it stops answering.";
    case "url":
      return "An outside service expects a ping from Argus every minute, and alerts you if the pings stop.";
    case "elsewhere":
      return "Something outside Argus watches it, by your word on the Alerts page.";
    case "prometheus":
      return "Prometheus alerts you if it cannot scrape Argus (the ArgusDown rule).";
    default:
      return "Nothing watches Argus itself yet. If it stopped, nobody would tell you: add a watcher on the Alerts page.";
  }
}

export const REPEATS = [[0, "Never"], [60, "Every hour"], [240, "Every 4 hours"],
  [720, "Every 12 hours"], [1440, "Once a day"]];

// ---- hosts (companions) ----

// "512 MB", "1.8 GB", "3.6 TB".
export function bytes(n) {
  if (n == null) return "–";
  const units = ["B", "KB", "MB", "GB", "TB", "PB"];
  let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i += 1; }
  return i === 0 ? `${n} B` : `${n < 10 ? n.toFixed(1) : Math.round(n)} ${units[i]}`;
}

export const DISK_WARN = 0.80;
export const DISK_FULL = 0.90; // pages, as on the server

export function diskTone(d) {
  const r = d.total ? d.used / d.total : 0;
  return r >= DISK_FULL ? "down" : r >= DISK_WARN ? "failing" : "up";
}

// A container with a problem: stopped, restarting or failing its health check.
export function containerTrouble(c) {
  return c.state !== "running" || c.health === "unhealthy";
}

// Problems first, ignored ones last, then by name.
export function sortContainers(list = [], ignored = []) {
  const rank = (c) => (ignored.includes(c.name) ? 2 : containerTrouble(c) ? 0 : 1);
  return [...list].sort((a, b) => (rank(a) - rank(b)) || a.name.localeCompare(b.name));
}

// One plain sentence per host: what is running and what needs a look.
export function hostSentence(host) {
  if (host.status === "waiting") return "Enrolled; waiting for its first report.";
  const r = host.report ?? {};
  const parts = [];
  if (r.containers) {
    const ignored = host.ignored ?? [];
    const bad = r.containers.filter((c) => !ignored.includes(c.name) && containerTrouble(c)).length;
    const n = r.containers.length;
    parts.push(n === 0 ? "no containers"
      : bad ? `${n} container${n === 1 ? "" : "s"}, ${bad} not running well`
      : `${n} container${n === 1 ? "" : "s"}, all running`);
  }
  const disks = r.disks ?? [];
  if (disks.length) {
    const fullest = Math.max(...disks.map((d) => (d.total ? d.used / d.total : 0)));
    parts.push(`${disks.length === 1 ? "disk" : `${disks.length} disks, fullest`} ${Math.round(fullest * 100)}% used`);
  }
  const units = failedUnits(host);
  if (units.length) parts.push(`${units.length} failed systemd unit${units.length === 1 ? "" : "s"}`);
  const p = r.updates?.pending;
  if (p) parts.push(`${p} update${p === 1 ? "" : "s"} waiting${r.updates.security ? ` (${r.updates.security} security)` : ""}`);
  if (r.reboot_required) parts.push("needs a reboot");
  const text = parts.length ? parts.join(", ") : "reporting";
  return text[0].toUpperCase() + text.slice(1) + ".";
}

// "VM 110 deals-lab on butts-lab, backed up 2d ago"
export function backupLabel(b, now = Date.now() / 1000) {
  const what = `${b.type === "lxc" ? "CT" : "VM"} ${b.vmid}${b.name ? ` ${b.name}` : ""} on ${b.server}`;
  return `${what}, ${b.at ? `backed up ${agoText(now - b.at)}` : "no backup yet"}`;
}

// A guest's name as Argus names its host (as companions.name_from does).
export function guestHostName(name) {
  return name.split(".")[0].toLowerCase().replace(/[^a-z0-9-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 63);
}

// What on a host needs a look, worst first, as short tags: [tone, text].
// How serious a CVE is, from its CVSS base score (the bands CVSS itself
// names). Red is reserved for critical (9.0+) and actively exploited flaws;
// high (7.0 to 8.9) is amber so scheduled security fixes do not read like an outage.
export function cvss(score) {
  if (typeof score !== "number") return null;
  const band = score >= 9 ? "critical" : score >= 7 ? "high" : score >= 4 ? "medium" : "low";
  const tone = band === "critical" ? "down" : band === "high" ? "failing" : "quiet";
  return { score: score.toFixed(1), band, tone, label: `${score.toFixed(1)} ${band}` };
}

// Reachability hint from a CVE's CVSS attack vector.
export function attackVectorLabel(vector) {
  if (vector === "network") return { label: "remote", remote: true, title: "Reachable over the network" };
  if (vector === "adjacent") return { label: "LAN", remote: false, title: "Reachable from the local network" };
  if (vector === "local") return { label: "local", remote: false, title: "Needs local access on this host" };
  if (vector === "physical") return { label: "physical", remote: false, title: "Needs physical access to this machine" };
  return null;
}

// Calm schedule context shown under pending updates on a host's Overview.
export function updatesScheduleNote(host) {
  const pending = host?.report?.updates?.pending ?? 0;
  if (!pending) return null;
  const urgent = host?.patching?.urgent?.pending?.length ?? 0;
  if (urgent > 0) return null;
  const plan = host?.patching?.plan;
  if (plan?.elsewhere) return "Patched outside Argus.";
  if (plan?.enabled) {
    const [, when] = patchLabel(host);
    return `Scheduled for its next patch window (${when}).`;
  }
  return null;
}

export function attention(host) {
  if (host.status === "waiting") return [["unknown", "waiting for its first report"]];
  const r = host.report ?? {};
  const out = [];
  // A refused report is the reason a host is quiet, so it replaces that tag.
  if (host.refused) out.push(["down", "report refused"]);
  else if (host.status === "quiet") out.push(["down", `quiet ${agoText(host.age)}`]);
  // A companion behind Argus is housekeeping, not a host at risk: Settings lists
  // it beside Update Argus, and the host's own page offers the reinstall.
  const ignored = host.ignored ?? [];
  const bad = (r.containers ?? []).filter((c) => !ignored.includes(c.name) && containerTrouble(c)).length;
  if (bad) out.push(["down", `${bad} container${bad === 1 ? "" : "s"} down`]);
  const units = failedUnits(host);
  if (units.length) out.push(["down", `${units.length} failed unit${units.length === 1 ? "" : "s"}`]);
  const last = host.patching?.runs?.[0];
  if (last?.result === "failed") out.push(["down", "last patch run failed"]);
  // An exploited or critical fix is waiting (design decision 22).
  const hot = host.patching?.urgent?.pending?.length ?? 0;
  if (hot) out.push(["down", `${hot} urgent security fix${hot === 1 ? "" : "es"}`]);
  for (const d of r.disks ?? []) {
    const tone = diskTone(d);
    if (tone !== "up") out.push([tone, `${d.mount} ${Math.round((d.used / d.total) * 100)}% full`]);
  }
  const u = r.updates;
  if (u?.error) out.push(["failing", "updates unreadable"]);
  else if (u?.pending) out.push([u.security ? "failing" : "unknown", `${u.pending} update${u.pending === 1 ? "" : "s"}${u.security ? `, ${u.security} security` : ""}`]);
  if (r.reboot_required) out.push(["failing", "needs a reboot"]);
  return out;
}

// Whether a host has an active issue worth flagging on the Hosts nav badge
// (not just quiet: also urgent CVEs, failed deploys/patches, full disks, etc.).
export function hostNeedsAction(host) {
  if (!host) return false;
  if (hostTone(host) === "down") return true;
  return (host.stacks ?? []).some((s) => ["failed", "refused", "rolled_back", "link"].includes(s.status));
}

const ISSUE_RANK = { check: 0, security: 1, deploy: 2, host: 3, container: 4, disk: 5, patching: 6, update: 7 };

// Every active problem across Argus (checks, hosts/patching/CVEs, deploys, and
// app updates) for the Overview attention strip, worst severity first.
export function overviewIssues({ checks = [], companions = [], updates = null } = {}) {
  const out = [];
  for (const c of checks) {
    if (c.status === "down" || c.status === "failing") {
      out.push({
        key: `check:${c.name}`, kind: "check", tone: c.status, title: c.name,
        status: c.status, detail: c.last_error || "", at: c.last_change, check: c.name,
      });
    }
  }
  let hasDeployFailure = false;
  for (const h of companions) {
    const base = `#/hosts?host=${encodeURIComponent(h.name)}`;
    const r = h.report ?? {};
    if (h.refused) {
      out.push({ key: `refused:${h.name}`, kind: "host", tone: "down", title: h.name,
        status: "report refused", detail: h.refused.why || "", href: base });
    } else if (h.status === "quiet") {
      out.push({ key: `quiet:${h.name}`, kind: "host", tone: "down", title: h.name,
        status: "gone quiet", detail: h.age ? `last heard ${agoText(h.age)}` : "", href: base });
    }
    const hot = h.patching?.urgent?.pending ?? [];
    if (hot.length) {
      const names = hot.slice(0, 3).map((p) => (typeof p === "string" ? p : p?.name)).filter(Boolean);
      out.push({
        key: `urgent:${h.name}`, kind: "security", tone: "down", title: h.name,
        status: "urgent CVE",
        detail: `${hot.length} urgent security fix${hot.length === 1 ? "" : "es"} waiting${names.length ? ` (${names.join(", ")}${hot.length > 3 ? ", …" : ""})` : ""}`,
        href: `${base}&tab=patching`,
      });
    }
    const lastPatch = h.patching?.runs?.[0];
    if (lastPatch?.result === "failed") {
      out.push({ key: `patch:${h.name}`, kind: "patching", tone: "down", title: h.name,
        status: "patch failed", detail: lastPatch.summary || "", at: lastPatch.finished || lastPatch.requested,
        href: `${base}&tab=patching` });
    }
    for (const s of h.stacks ?? []) {
      if (["failed", "refused", "rolled_back"].includes(s.status)) {
        hasDeployFailure = true;
        out.push({ key: `deploy:${h.name}:${s.path}`, kind: "deploy", tone: "down",
          title: `${s.name} on ${h.name}`, status: `deploy ${s.status.replace("_", " ")}`,
          detail: s.detail || "", at: s.at, href: `${base}&tab=deploys` });
      } else if (s.status === "link") {
        out.push({ key: `link:${h.name}:${s.path}`, kind: "deploy", tone: "failing",
          title: `${s.name} on ${h.name}`, status: "needs linking",
          detail: "running from its own folder; link it to deploy from git", href: `${base}&tab=deploys` });
      }
    }
    const ignored = h.ignored ?? [];
    const badCtrs = (r.containers ?? []).filter((c) => !ignored.includes(c.name) && containerTrouble(c));
    if (badCtrs.length) {
      out.push({ key: `ctrs:${h.name}`, kind: "container", tone: "down", title: h.name,
        status: `${badCtrs.length} container${badCtrs.length === 1 ? "" : "s"} down`,
        detail: badCtrs.map((c) => c.name).slice(0, 3).join(", "), href: `${base}&tab=containers` });
    }
    const units = failedUnits(h);
    if (units.length) {
      out.push({ key: `units:${h.name}`, kind: "host", tone: "down", title: h.name,
        status: `${units.length} failed unit${units.length === 1 ? "" : "s"}`,
        detail: units.slice(0, 3).join(", "), href: base });
    }
    for (const d of r.disks ?? []) {
      const tone = diskTone(d);
      if (tone !== "up") {
        out.push({ key: `disk:${h.name}:${d.mount}`, kind: "disk", tone, title: h.name,
          status: `${d.mount} ${Math.round((d.used / d.total) * 100)}% full`,
          detail: `${bytes(d.total - d.used)} free`, href: base });
      }
    }
    if (r.reboot_required) {
      out.push({ key: `reboot:${h.name}`, kind: "patching", tone: "failing", title: h.name,
        status: "needs a reboot", detail: "reboot pending to finish updates", href: `${base}&tab=patching` });
    }
  }
  for (const repo of updates?.repos ?? []) {
    const st = lifecycle(repo);
    if (!st.you) continue;
    // Avoid duplicating a deploy failure already surfaced from the host's stack.
    if (hasDeployFailure && st.column === "deploy" && st.tone === "down") continue;
    out.push({
      key: `update:${repo.name}`, kind: "update", tone: st.tone === "down" ? "down" : "failing",
      title: repo.name, status: st.label.toLowerCase(), detail: st.sentence || "",
      href: `#/updates/${encodeURIComponent(repo.name)}`,
    });
  }
  const sev = (t) => (t === "down" ? 0 : 1);
  return out.sort((a, b) => sev(a.tone) - sev(b.tone) || (ISSUE_RANK[a.kind] ?? 9) - (ISSUE_RANK[b.kind] ?? 9) || a.title.localeCompare(b.title));
}

// Whole-homelab Overview headline: checks lead when checks have trouble, but
// urgent CVEs, failed deploys or waiting updates are never hidden behind "All quiet."
export function overviewHeadline(checkSum, alertSum, issues = []) {
  if (!checkSum.total || checkSum.down || checkSum.failing || checkSum.unknown) {
    return headline(checkSum, alertSum);
  }
  const other = issues.filter((i) => i.kind !== "check");
  if (!other.length) return "All quiet.";
  const sec = other.filter((i) => i.kind === "security").length;
  const dep = other.filter((i) => i.kind === "deploy").length;
  const upd = other.filter((i) => i.kind === "update").length;
  if (sec && sec === other.length) {
    return `Checks are up, ${sec === 1 ? "1 host has an urgent security fix" : `${sec} hosts have urgent security fixes`}.`;
  }
  if (dep && dep === other.length) {
    return `Checks are up, ${dep === 1 ? "1 deploy needs a look" : `${dep} deploys need a look`}.`;
  }
  if (upd && upd === other.length) {
    return `Checks are up, ${upd === 1 ? "1 app update waits for you" : `${upd} app updates wait for you`}.`;
  }
  return `Checks are up, ${other.length === 1 ? "1 other item needs a look" : `${other.length} other items need a look`}.`;
}

// Summary for the Hosts pillar meter on Overview.
export function hostsSummary(companions = []) {
  const total = companions.length;
  const down = companions.filter((h) => hostNeedsAction(h)).length;
  const urgent = companions.filter((h) => (h.patching?.urgent?.pending?.length ?? 0) > 0).length;
  const secUpdates = companions.filter((h) => (h.report?.updates?.security ?? 0) > 0).length;
  const pending = companions.filter((h) => (h.report?.updates?.pending ?? 0) > 0).length;
  const ok = total - down;
  const tone = down ? "down" : secUpdates ? "failing" : "up";
  const sub = urgent ? `${urgent} urgent security`
    : down ? `${down} need${down === 1 ? "s" : ""} a look`
    : secUpdates ? `${secUpdates} with OS security updates`
    : pending ? `${pending} with OS updates`
    : "all ok";
  const href = urgent || secUpdates ? "#/hosts?view=patching" : "#/hosts";
  return { total, ok, tone, sub, href };
}

// Summary for the Updates pillar meter on Overview.
export function updatesSummary(updates) {
  const tracked = (updates?.repos ?? []).map((r) => lifecycle(r)).filter((s) => s.label !== "Not tracked");
  const total = tracked.length;
  const needYou = tracked.filter((s) => s.you).length;
  const moving = tracked.filter((s) => !s.you && s.tone === "accent").length;
  const ok = total - needYou;
  const tone = tracked.some((s) => s.you && s.tone === "down") ? "down"
    : needYou ? "failing"
    : moving ? "accent"
    : "up";
  const sub = needYou ? `${needYou} need you`
    : moving ? `${moving} on the way`
    : "all up to date";
  return { total, ok, tone, sub, href: "#/updates" };
}

// The colour of a host's dot: the worst thing on it, so a host with a red tag
// never shows a green dot. Plain pending updates do not colour it.
export function hostTone(host) {
  if (host.status === "waiting") return "unknown";
  const tones = attention(host).map(([t]) => t);
  return tones.includes("down") ? "down" : tones.includes("failing") ? "failing" : "up";
}

// The word next to a host's name. A host whose reports Argus refuses is running,
// so it is never called "gone quiet".
const HOST_STATUS = { ok: ["up", "reporting"], quiet: ["down", "gone quiet"], waiting: ["unknown", "waiting"] };
export function hostStatus(host) {
  return host.refused ? ["down", "report refused"] : HOST_STATUS[host.status];
}

// Whether what a host's page shows is only its last report: it went quiet, or
// Argus refuses what it sends now. Its containers and guests may have stopped
// since, so they are shown as last seen, never as running now.
export function lastSeenOnly(host) {
  return host.status === "quiet" || Boolean(host.refused);
}

// A guest's dot on its server's page: its own companion's state when it has one
// (a guest can be down while its server's last report says running).
export function guestTone(server, guestHost) {
  if (guestHost) return guestHost.status === "ok" && !guestHost.refused ? hostTone(guestHost) : hostStatus(guestHost)[0];
  return lastSeenOnly(server) ? "unknown" : "hollow";
}

// Which of the host's tabs shows what a "needs a look" tag is about.
export function attentionTab(text) {
  if (/container/.test(text)) return "containers";
  if (/patch run|urgent security|reboot/.test(text)) return "patching";
  return "overview";
}

const SHORT_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];

// The patch column: "Tue 03:00", "elsewhere" or "not set".
export function patchLabel(host) {
  const p = host.patching?.plan;
  if (host.read_only) return ["unknown", "monitoring only"];
  if (!p) return ["unknown", "–"];
  if (p.elsewhere) return ["unknown", "by something else"];
  if (p.enabled) return ["up", `${SHORT_DAYS[p.day]} ${p.time}`];
  return ["unknown", "not set"];
}

// Hosts as a tree: each Proxmox server with its guests (a guest that has Argus
// is its own host, shown under its server), then the other hosts.
export function hostTree(hosts) {
  const byName = new Map(hosts.map((h) => [h.name, h]));
  const placed = new Set();
  const servers = hosts.filter((h) => h.report?.proxmox);
  const rows = [];
  for (const s of servers) {
    placed.add(s.name);
    const guests = s.report.proxmox.guests.map((g) => {
      const h = byName.get(guestHostName(g.name || ""));
      const host = h && !h.report?.proxmox && !placed.has(h.name) ? h : null;
      if (host) placed.add(host.name);
      return { guest: g, host };
    });
    rows.push({ host: s, guests });
  }
  for (const h of hosts) if (!placed.has(h.name)) rows.push({ host: h, guests: [] });
  return rows;
}

// Whether one host matches the Hosts list filter and search query (matches
// host name, address, OS, managed stacks, adoptable projects or containers).
export function hostMatches(host, { filter = "all", q = "" } = {}) {
  if (!host) return false;
  if (filter === "attention" && host.status === "ok" && attention(host).length === 0) return false;
  if (filter === "updates" && (host.report?.updates?.pending ?? 0) === 0) return false;
  if (filter === "deploys" && !(host.stacks?.length || host.adoptable?.length)) return false;
  const needle = q.trim().toLowerCase();
  if (!needle) return true;
  const hay = [
    host.name,
    host.address,
    host.report?.os,
    ...(host.stacks ?? []).flatMap((s) => [s.name, s.path]),
    ...(host.adoptable ?? []).map((a) => a.project),
    ...(host.report?.containers ?? []).flatMap((c) => [c.name, c.project]),
  ].filter(Boolean).join(" ").toLowerCase();
  return hay.includes(needle);
}

// Filters a hostTree() result while keeping a Proxmox server row whenever any
// of its guests match, narrowing its guests to the ones that matched.
export function filterHostTree(rows, opts = {}) {
  const { filter = "all", q = "" } = opts;
  const needle = q.trim().toLowerCase();
  if (filter === "all" && !needle) return rows;
  const out = [];
  for (const row of rows) {
    const serverOk = hostMatches(row.host, opts);
    if (!row.host.report?.proxmox) {
      if (serverOk) out.push(row);
      continue;
    }
    const guests = row.guests.filter((g) => (g.host
      ? hostMatches(g.host, opts)
      : filter === "all" && needle && (g.guest.name || "").toLowerCase().includes(needle)));
    if (serverOk || guests.length > 0) {
      out.push({ host: row.host, guests: serverOk && !needle && filter === "all" ? row.guests : guests });
    }
  }
  return out;
}

// A short line under a host's name: what it is and where.
export function hostSub(host, guest) {
  const r = host?.report ?? {};
  const os = r.proxmox ? "Proxmox VE" : (r.os || "").replace(/ GNU\/Linux/, "").replace(/\s*\(.*\)$/, "");
  return [guest && `${guest.type === "lxc" ? "CT" : "VM"} ${guest.vmid}`, os, host?.address].filter(Boolean).join(" · ");
}

// Why adding Argus to a guest failed, in plain words, and what to do next.
// `manual` says whether running Add a host in the guest is the way out.
export function installHelp(output = "", guest = {}, origin = globalThis.location?.origin ?? "Argus") {
  const o = output.toLowerCase();
  const vm = guest.type === "qemu";
  if (o.includes("install: not found") || o.includes("home assistant os")) {
    return { title: "This guest is an appliance", manual: false, steps: [
      "Appliances such as Home Assistant OS have no standard tools and update themselves, so they cannot run a companion.",
      "Press Skip: it stops counting, and Add Argus to all leaves it out."] };
  }
  if (vm && (o.includes("guest agent") || o.includes("qemu-guest-agent"))) {
    return { title: "The QEMU guest agent is not running in this VM", manual: true,
      lead: "Argus reaches a VM through its guest agent. Add Argus by hand (below), or turn the agent on:", steps: [
      "In the VM, install and start it. Debian, Ubuntu: `sudo apt install -y qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent` Rocky, Fedora: `sudo dnf install -y qemu-guest-agent && sudo systemctl enable --now qemu-guest-agent`",
      "In Proxmox: the VM's Options, QEMU Guest Agent, Enabled.",
      "Shut the VM down and start it again (a reboot from inside is not enough), then Try again."] };
  }
  if (o.includes("not running") && !o.includes("agent")) {
    return { title: "The guest is not running", manual: false, steps: ["Start it in Proxmox, then Try again; or Skip it if it stays off."] };
  }
  if (/curl: \((6|7|28)\)/.test(o) || o.includes("could not resolve") || o.includes("timed out") || o.includes("connection refused")) {
    return { title: "The guest could not reach Argus", manual: true, steps: [
      `It tried ${origin}. Check the guest's network (gateway, DNS) and any firewall between it and Argus, then Try again.`] };
  }
  if (o.includes("pinnedpubkey") || o.includes("curl: (90)") || o.includes("curl: (60)")) {
    return { title: "Argus's certificate did not match", manual: false, steps: [
      "Something between the guest and Argus answered with another certificate (a proxy?). Make sure the guest reaches Argus directly, then Try again."] };
  }
  if (o.includes("code") && (o.includes("expired") || o.includes("used") || o.includes("401") || o.includes("403"))) {
    return { title: "The one-time code ran out", manual: false, steps: ["Press Try again: it makes a new code."] };
  }
  if (o.includes("never answered")) {
    return { title: "The Proxmox server never picked it up", manual: true, steps: [
      "The server's companion may be out of date or not reporting. Check the server's row, then Try again."] };
  }
  return { title: "Adding Argus failed", manual: true, steps: ["The output below says what went wrong. Try again, or add Argus by hand."] };
}

// A Proxmox server is patched only when every guest on it has a recent backup.
// Guests left out of backups on purpose (a model cache, say) can be marked so.
export function guestsNet(host, days, now = Date.now() / 1000) {
  const ignored = host.ignored ?? [];
  return (host.report?.proxmox?.guests ?? []).map((g) => {
    const age = g.backup ? now - g.backup.at : null;
    const exempt = ignored.includes(`nobackup:${g.vmid}`);
    return { ...g, age, exempt, ok: exempt || (age !== null && age < days * 86400) };
  });
}


// Failed systemd units the owner has not set aside (Ignore on the host page).
export function failedUnits(host) {
  const ignored = host.ignored ?? [];
  return (host.report?.failed_units ?? []).filter((u) => !ignored.includes(`unit:${u}`));
}

// ---- where a check runs, and checks of one port ----

const LOOPBACK = new Set(["127.0.0.1", "localhost", "::1"]);
const isIP = (h) => /^[0-9.]+$/.test(h) || h.includes(":");

// The host and port a check knocks on (as the server's config.endpoint).
export function endpoint(c) {
  let host, port;
  if (c.kind === "tcp") {
    const i = c.target.lastIndexOf(":");
    host = c.target.slice(0, i).replace(/^\[|\]$/g, ""); port = Number(c.target.slice(i + 1));
  } else if (c.kind === "http") {
    try {
      const u = new URL(c.target);
      host = u.hostname.replace(/^\[|\]$/g, ""); port = Number(u.port) || (u.protocol === "https:" ? 443 : 80);
    } catch { return null; }
  } else return null;
  if (c.companion && LOOPBACK.has(host)) host = `companion:${c.companion}`;
  return `${host}:${port}`;
}

// Where a check runs: the host it probes, by its companion or its address;
// "Websites" for a public name; "Other devices" for an address with no companion.
export function placeOf(c, hosts = []) {
  if (c.companion) return c.companion;
  let host = c.target;
  if (c.kind === "http") { try { host = new URL(c.target).hostname; } catch { /* keep */ } }
  else if (c.kind === "tcp") host = c.target.slice(0, c.target.lastIndexOf(":"));
  host = host.replace(/^\[|\]$/g, "");
  const h = hosts.find((x) => x.address === host || x.name === host);
  if (h) return h.name;
  return isIP(host) ? "Other devices" : "Websites";
}

// Checks tied to one host: running via its companion, targeting its address or
// name, or named after the host itself.
export function hostChecks(host, checks = []) {
  if (!host) return [];
  return checks.filter((c) => placeOf(c, [host]) === host.name || c.name === host.name);
}

// Checks that knock on the same port, each set with the one to keep first:
// the one that alerts you, then HTTP (it proves the app answers) over TCP,
// then the one with a path.
export function duplicates(checks) {
  const by = {};
  for (const c of checks) {
    const e = endpoint(c);
    if (e) (by[e] ??= []).push(c);
  }
  const hasPath = (c) => {
    if (c.kind !== "http") return false;
    try { return new URL(c.target).pathname.length > 1; } catch { return false; }
  };
  const score = (c) => (c.severity === "critical" ? 4 : 0) + (c.kind === "http" ? 2 : 0)
    + (hasPath(c) ? 1 : 0);
  return Object.values(by).filter((l) => l.length > 1)
    .map((l) => [...l].sort((a, b) => score(b) - score(a) || a.name.localeCompare(b.name)));
}

// Each host's machine: a guest's Proxmox server, else the host itself, as on
// the Hosts page. Checks grouped by host sit under these.
export function machineOf(hosts = []) {
  const out = {};
  for (const { host, guests } of hostTree(hosts)) {
    out[host.name] = host.name;
    for (const g of guests) if (g.host) out[g.host.name] = host.name;
  }
  return out;
}

// A security advisory or CVE on its distro's own page.
export function advisoryUrl(id, os = "") {
  if (typeof id !== "string") return null;
  const ubuntu = /ubuntu/i.test(os);
  if (/^RLSA-\d{4}:\d+$/.test(id)) return `https://errata.rockylinux.org/${id}`;
  if (/^USN-\d+-\d+$/.test(id)) return `https://ubuntu.com/security/notices/${id}`;
  if (/^(?:DSA|DLA)-\d+(?:-\d+)?$/.test(id)) return `https://security-tracker.debian.org/tracker/${id}`;
  if (/^CVE-\d{4}-\d{4,7}$/.test(id)) {
    if (ubuntu) return `https://ubuntu.com/security/${id}`;
    if (/debian/i.test(os)) return `https://security-tracker.debian.org/tracker/${id}`;
    return `https://www.cve.org/CVERecord?id=${id}`;
  }
  return null;
}

// ---- patching several hosts at once (Hosts, Patching) ----

// Why Patch now is not offered for a host, or null when it is. The server has
// the last word; this keeps a row that cannot run from being ticked at all.
export function cannotPatch(host) {
  const pt = host.patching;
  if (host.status !== "ok") return "not reporting";
  if (host.read_only) return "monitoring only";
  if (!pt) return "no patch plan";
  if (pt.plan.elsewhere) return "patched by something else";
  if (!pt.safety.ok) return "no recent backup";
  return null;
}

// Why the single-host Patch now button will be refused by the server, or null.
export function patchNowBlocker(pt) {
  if (!pt || pt.plan?.elsewhere || pt.safety?.ok) return null;
  if (pt.safety?.backup || pt.plan?.backup) return pt.safety.net || "no recent backup";
  return "no recent backup";
}

// Every host with updates waiting, the ones with security updates first. Each
// row says whether it can be patched now, and whether it is already on its way.
export function updatesWaiting(hosts) {
  return hosts
    .filter((h) => (h.report?.updates?.pending ?? 0) > 0)
    .map((h) => {
      const u = h.report.updates;
      const last = h.patching?.runs?.[0];
      const state = last && (last.result === "granted" || last.result === "running") ? "patching now"
        : h.patching?.requested ? "waiting its turn" : null;
      return { host: h, name: h.name, pending: u.pending, security: u.security ?? 0,
               urgent: (h.patching?.urgent?.pending ?? []).length > 0,
               server: Boolean(h.report.proxmox), why: cannotPatch(h), state };
    })
    .sort((a, b) => (b.security > 0) - (a.security > 0) || a.name.localeCompare(b.name));
}

// What is ticked before the owner touches anything: every host with a security
// update that can be patched now. A Proxmox server is never ticked for them:
// its update restarts every guest on it, so that is chosen, not defaulted.
export function pickedByDefault(rows) {
  return rows.filter((r) => r.security > 0 && !r.why && !r.state && !r.server).map((r) => r.name);
}

// Settings, Argus and companions: one line for every host's companion, and the
// ones behind Argus's build. current is null on a development build (no verdict).
export function companionsSummary(rows) {
  const behind = rows.filter((r) => r.current === false);
  const versions = [...new Set(rows.map((r) => r.version).filter(Boolean))];
  const n = rows.length;
  if (!rows.some((r) => r.current !== null)) {
    return { ok: false, behind: [], line: `${n} companion${n === 1 ? "" : "s"}, on ${versions.join(", ") || "an unknown version"}.` };
  }
  if (!behind.length) {
    return { ok: true, behind, line: n === 1 ? `Up to date${versions.length ? `, on ${versions[0]}` : ""}.`
      : `All ${n} up to date${versions.length === 1 ? `, on ${versions[0]}` : ""}.` };
  }
  return { ok: false, behind, line: `${n - behind.length} of ${n} up to date. Each updates itself a few minutes after Argus does.` };
}

// The eye in the ring. How far the iris can travel from the centre, in the
// ring's 200-unit drawing: further sideways than up and down, as in an almond.
export const GAZE_REACH = { x: 17, y: 7 };

// Where the iris sits to look along `angle` (radians, the same as the ring's
// ticks: 0 is right, positive turns clockwise because y points down). `reach`
// is 0 for straight ahead up to 1 for as far as the eye can turn.
export function gazeAt(angle, reach = 1) {
  return { x: Math.cos(angle) * GAZE_REACH.x * reach, y: Math.sin(angle) * GAZE_REACH.y * reach };
}

// A look around when nothing is wrong: now and then straight ahead, otherwise
// somewhere at random. `rand` returns 0 to 1, like Math.random.
export function wanderGaze(rand) {
  if (rand() < 0.25) return { x: 0, y: 0 };
  return gazeAt(rand() * 2 * Math.PI, 0.35 + rand() * 0.65);
}

// ---- security alerts on Apps (Updates view) ----

const ALERT_SEVERITIES = ["critical", "high", "medium", "low", "unrated"];

// Collapsed app row chip: colored "N alert(s)" only when at least 1 unmuted alert
// is actionable; muted neutral "N unfixed" when only unfixed alerts remain; else null.
export function alertSummary(alerts = []) {
  const list = alerts ?? [];
  const actionable = list.filter((a) => a.actionable !== false);
  if (actionable.length > 0) {
    const worst = ALERT_SEVERITIES.find((s) => actionable.some((a) => a.severity === s)) ?? "unrated";
    return {
      kind: "actionable",
      count: actionable.length,
      severity: worst,
      label: `${actionable.length} alert${actionable.length > 1 ? "s" : ""}`,
    };
  }
  const unfixed = list.filter((a) => !a.fixed_in);
  if (unfixed.length > 0) {
    return {
      kind: "unfixed",
      count: unfixed.length,
      severity: null,
      label: `${unfixed.length} unfixed`,
    };
  }
  return null;
}

// Inline status chip for one advisory row: matching PR, fixed_in, or no fix yet.
export function alertStatusChip(alert) {
  if (alert?.pr) {
    const n = alert.pr.number;
    if (alert.pr.waits_for_you) {
      return { text: `PR #${n} waits for you`, className: "chip chip-link chip-critical", url: alert.pr.url };
    }
    if (alert.pr.ci === "failure") {
      return { text: `PR #${n} failed CI`, className: "chip chip-link ci-failure", url: alert.pr.url };
    }
    if (alert.pr.ci === "success") {
      return { text: `PR #${n} passed CI`, className: "chip chip-link ci-success", url: alert.pr.url };
    }
    return { text: `PR #${n} running`, className: "chip chip-link ci-running", url: alert.pr.url };
  }
  if (alert?.fixed_in) {
    return { text: `fixed in ${alert.fixed_in}`, className: "chip", url: null };
  }
  return { text: "no fix yet", className: "chip chip-unfixed", url: null };
}

// Plain-English return timing for a muted advisory.
export function muteReturnLabel(mute, now) {
  if (!mute) return "";
  if (mute.mode === "until_fix") return "Returns when a fix ships";
  if (mute.mode === "for_30d") {
    const left = Math.max(0, (mute.until ?? 0) - now);
    if (left >= 86400) return `Returns in ${Math.ceil(left / 86400)}d`;
    if (left >= 3600) return `Returns in ${Math.ceil(left / 3600)}h`;
    return "Returns soon";
  }
  return "Until unmuted";
}

// Second line shown on an open advisory whose previous mute ended.
export function returnedText(returned) {
  if (!returned) return "";
  const head = `Returned: ${returned.reason}.`;
  if (!returned.note) return head;
  const note = returned.note.trim();
  const punctuated = /[.!?]$/.test(note) ? note : `${note}.`;
  return `${head} Your note: “${punctuated}”`;
}

import { useEffect, useState } from "react";
import { send } from "../api.js";
import Pipeline, { pipelineBehind } from "./Pipeline.jsx";
import Track from "./Track.jsx";
import {
  STAGES, isAuto, agoText, alertStatusChip, alertSummary, lifecycle, lifecycleHeadline,
  muteReturnLabel, recentMerges, returnedText, safeHref, tidyTitle,
} from "../lib.js";

const ALERT_ID_RE = /^[A-Za-z0-9._-]{3,80}$/;

const CI = { success: "passed", failure: "failed", running: "running", none: "no CI yet" };
const GROUPS = [
  ["you", "Needs you", "A person has to act before these move again."],
  ["moving", "On the way", "The pipeline is working on these; nothing to do."],
  ["done", "Up to date", "Running their newest change."],
  ["untracked", "Not tracked", "No CI runs on the default branch, so there is nothing to follow. Open one to add Argus's pipeline."],
];

function Link({ href, className, children }) {
  const safe = safeHref(href);
  return safe
    ? <a className={className} href={safe} target="_blank" rel="noreferrer">{children}</a>
    : <span className={className}>{children}</span>;
}

const untracked = (s) => s.label === "Not tracked";
const groupOf = (s) => (s.you ? "you" : s.tone === "accent" ? "moving" : untracked(s) ? "untracked" : "done");

// Where every app is right now: one column per stage a change passes through.
// When nothing is in flight, collapses into a compact one-line trail until asked.
function Board({ rows }) {
  const [expanded, setExpanded] = useState(false);
  const tracked = rows.filter((r) => !untracked(r.state));
  const active = tracked.filter((r) => r.state.column !== "live").length;
  const live = tracked.length - active;
  if (active === 0 && !expanded) {
    return (
      <div className="board-quiet" aria-label="Pipeline stages">
        <ol className="board-trail">
          {STAGES.map(([key, title], i) => (
            <li key={key} className={key === "live" ? "trail-live" : ""}>
              <span className="lane-n">{i + 1}</span>
              <span>{title}</span>
              {key === "live" && live > 0 && <span className="trail-count">{live}</span>}
            </li>
          ))}
        </ol>
        <button className="link-button small" onClick={() => setExpanded(true)}>Show board</button>
      </div>
    );
  }
  return (
    <div className="board-wrap">
      <ol className="board" aria-label="Where each app is">
        {STAGES.map(([key, title, hint], i) => {
          const here = rows.filter((r) => r.state.column === key && !untracked(r.state));
          return (
            <li key={key} className={`lane ${here.length ? "lane-busy" : ""}`}>
              <div className="lane-head">
                <span className="lane-n">{i + 1}</span>
                <span className="lane-title">{title}</span>
                <span className="lane-count">{here.length}</span>
              </div>
              <p className="lane-hint">{hint}</p>
              <div className="lane-apps">
                {!here.length && <span className="lane-empty">none</span>}
                {key === "live" && here.length > 0 && <a className="lane-empty" href="#up-to-date">listed below</a>}
                {key !== "live" && here.map(({ repo, state }) => (
                  <a key={repo.name} href={`#/updates/${encodeURIComponent(repo.name)}`}
                     className={`app-chip tone-bg-${state.tone}`} title={state.label}>
                    {repo.name}
                  </a>
                ))}
              </div>
            </li>
          );
        })}
      </ol>
      {active === 0 && (
        <p className="board-toggle"><button className="link-button small" onClick={() => setExpanded(false)}>Collapse board</button></p>
      )}
    </div>
  );
}

// Repos on an older version of Argus's pipeline: one line with links, plus an
// "Update all" button when signed in to open every pipeline PR in sequence.
function PipelineBehind({ repos, csrf }) {
  const behind = repos.filter((r) => pipelineBehind(r.pipeline));
  const [busy, setBusy] = useState(null); // { i, total, name }
  const [opened, setOpened] = useState([]); // [{ name, url }]
  const [errors, setErrors] = useState([]);
  if (!behind.length && !opened.length) return null;
  const latest = behind[0]?.pipeline?.latest;
  const updateAll = async () => {
    setErrors([]);
    const done = [];
    const errs = [];
    for (let i = 0; i < behind.length; i++) {
      const r = behind[i];
      if (!r.owner || !r.repo) continue;
      setBusy({ i: i + 1, total: behind.length, name: r.name });
      const path = `/api/github/pipeline/${encodeURIComponent(r.owner)}/${encodeURIComponent(r.repo)}`;
      try {
        const plan = await send("GET", path, undefined, csrf);
        if (plan.blocked) {
          errs.push(`${r.name}: ${plan.blocked}`);
          continue;
        }
        const images = (plan.images ?? []).map((im) => ({ job: im.job, image: im.image, test_command: im.test_command }));
        const out = await send("POST", path, { images }, csrf);
        done.push({ name: r.name, url: out.url });
        setOpened([...done]);
      } catch (e) {
        if (e.detail?.needs_permission) {
          errs.push(`${r.name}: Argus's GitHub App needs write access (open one repo's Pipeline section for steps).`);
          break;
        }
        errs.push(`${r.name}: ${e.message}`);
      }
    }
    setBusy(null);
    setErrors(errs);
  };
  return (
    <div className="banner banner-warn pipe-behind" role="status">
      {behind.length > 0 && (
        <p>
          <strong>{behind.length === 1 ? "1 repo runs" : `${behind.length} repos run`} an older version of Argus&apos;s pipeline.</strong>{" "}
          Version {latest} scans lockfiles directly (including Rust and Go), keeps tokens away from PR builds, holds 0.x minor bumps for review, and waits a week before taking a new release.
          Open each one and press <strong>Update the pipeline</strong>:{" "}
          {behind.map((r, i) => (
            <span key={r.name}>{i ? ", " : ""}<a href={`#/updates/${encodeURIComponent(r.name)}`}>{r.name}</a></span>
          ))}.
        </p>
      )}
      {csrf && behind.length > 0 && (
        <div className="actions" style={{ marginTop: 8 }}>
          <button className="btn btn-small btn-primary" disabled={Boolean(busy)} onClick={updateAll}>
            {busy ? `Opening ${busy.i} of ${busy.total}: ${busy.name}…`
              : behind.length === 1 ? `Update ${behind[0].name}` : `Update all (${behind.length})`}
          </button>
          <span className="muted small">Opens a pull request in each repo; you merge them on GitHub.</span>
        </div>
      )}
      {opened.length > 0 && (
        <p className="small form-ok">
          Pull request{opened.length === 1 ? "" : "s"} opened:{" "}
          {opened.map((o, i) => (
            <span key={o.name}>{i ? ", " : ""}<Link href={o.url}>{o.name}</Link></span>
          ))}.
        </p>
      )}
      {errors.length > 0 && <p className="small form-error" role="alert">{errors.join(" · ")}</p>}
    </div>
  );
}

function StatusChip({ alert }) {
  const chip = alertStatusChip(alert);
  return chip.url
    ? <Link href={chip.url} className={chip.className}>{chip.text}</Link>
    : <span className={chip.className}>{chip.text}</span>;
}

// Inline form to mute one advisory, mirroring PauseForm in CheckDrawer.jsx.
function MuteForm({ repo, alert, csrf, onDone, onCancel }) {
  const hasFix = Boolean(alert.fixed_in);
  const [note, setNote] = useState("");
  const [mode, setMode] = useState(hasFix ? "for_30d" : "until_fix");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const radioName = `mute-mode-${repo.name}-${alert.id}`;
  const save = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const path = `/api/updates/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/alerts/${encodeURIComponent(alert.id)}/mute`;
      await send("PUT", path, { mode, note }, csrf);
      onDone();
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };
  return (
    <form className="pause-form mute-form" onSubmit={save}>
      <label className="field">
        <span>Why (optional)</span>
        <input value={note} maxLength={240} autoFocus onChange={(e) => setNote(e.target.value)}
               placeholder="Not exposed: atlas does not use ImageMath" />
      </label>
      {!hasFix ? (
        <label className="toggle">
          <input type="radio" name={radioName} checked={mode === "until_fix"} onChange={() => setMode("until_fix")} />
          <span><strong>Until a fix is published</strong>
            <small>Returns if a fix ships and is not installed yet.</small></span>
        </label>
      ) : (
        <label className="toggle">
          <input type="radio" name={radioName} checked={mode === "for_30d"} onChange={() => setMode("for_30d")} />
          <span><strong>For 30 days</strong>
            <small>Returns in 30 days if still open.</small></span>
        </label>
      )}
      <label className="toggle">
        <input type="radio" name={radioName} checked={mode === "until_unmuted"} onChange={() => setMode("until_unmuted")} />
        <span><strong>Until I unmute it</strong>
          <small>Stays quiet for this advisory. Returns if it becomes critical or actively exploited.</small></span>
      </label>
      {error && <p className="form-error">{error}</p>}
      <div className="actions">
        <button className="btn btn-small" type="submit" disabled={busy}>{busy ? "Muting…" : "Mute alert"}</button>
        <button className="link-button" type="button" disabled={busy} onClick={onCancel}>Cancel</button>
      </div>
    </form>
  );
}

function Details({ repo, now, csrf, reload }) {
  const [confirmHide, setConfirmHide] = useState(false);
  const [hiding, setHiding] = useState(false);
  const [hideErr, setHideErr] = useState(null);
  const [mutingId, setMutingId] = useState(null);
  const [showMuted, setShowMuted] = useState(false);
  const [busyAlert, setBusyAlert] = useState(null);
  const [alertErr, setAlertErr] = useState(null);
  const byGate = repo.merged.filter((m) => isAuto(m.by)).length;
  const wireHref = csrf && !repo.check ? `#/?add=${encodeURIComponent(repo.name)}` : null;
  const built = (repo.track ?? []).some((s) => s.key === "built" && s.status === "done");
  const deployed = (repo.track ?? []).some((s) => s.key === "deployed");
  const fullName = repo.owner && repo.repo ? `${repo.owner}/${repo.repo}` : null;
  const mutedAlerts = repo.muted_alerts ?? [];
  const imageHint = repo.owner && repo.repo && repo.main?.sha
    ? `ghcr.io/${repo.owner.toLowerCase()}/${repo.repo.toLowerCase()}:sha-${repo.main.sha}` : null;
  const hideRepo = async () => {
    setHiding(true);
    setHideErr(null);
    try {
      const g = await send("GET", "/api/github");
      const hidden = (g.repos ?? []).filter((x) => x.hidden).map((x) => x.full_name);
      await send("PUT", "/api/github", { hidden: [...new Set([...hidden, fullName])] }, csrf);
      reload?.();
    } catch (e) {
      setHideErr(e.message);
      setHiding(false);
    }
  };
  const deleteMute = async (alertId) => {
    setBusyAlert(alertId);
    setAlertErr(null);
    try {
      const path = `/api/updates/${encodeURIComponent(repo.owner)}/${encodeURIComponent(repo.repo)}/alerts/${encodeURIComponent(alertId)}/mute`;
      await send("DELETE", path, undefined, csrf);
      reload?.();
    } catch (e) {
      setAlertErr(e.message);
    }
    setBusyAlert(null);
  };
  return (
    <div className="app-more">
      <Track steps={repo.track} now={now} wireHref={wireHref} />
      {built && !deployed && (
        <p className="small muted">
          Not deployed by Argus yet. Run it on a host with Compose
          {imageHint && <> using <code>{imageHint}</code></>} and adopt it under{" "}
          <a href="#/deploy">Deploy from git</a> (or on that host&apos;s Deploys tab).
        </p>
      )}
      {repo.updates.length > 0 && (
        <>
          <h4 className="eyebrow">open update PRs</h4>
          <ul className="prs">
            {repo.updates.map((u) => (
              <li key={u.number}>
                <Link href={u.url}>{u.title}</Link>
                {u.waits_for_you
                  ? <span className="chip chip-critical">waits for you</span>
                  : <span className={`chip ci-${u.ci}`}>CI {CI[u.ci] ?? u.ci}</span>}
              </li>
            ))}
          </ul>
        </>
      )}
      {repo.missing_dependabot?.length > 0 && (
        <p className="small st-failing">
          Not watched by Dependabot:{" "}
          {repo.missing_dependabot.map((m) => `${m.ecosystem} (${m.directory})`).join(", ")}.{" "}
          Add entries in <code>.github/dependabot.yml</code> so update PRs arrive for those lockfiles.
        </p>
      )}
      {(repo.lockfile_audit?.status === "failed" || repo.lockfile_audit?.status === "incomplete") && (
        <p className="small st-failing" role="alert">
          Lockfile audit {repo.lockfile_audit.status}
          {repo.lockfile_audit.error ? `: ${repo.lockfile_audit.error}` : ""}. Retried on the next poll.
        </p>
      )}
      {repo.alerts?.length > 0 && (
        <>
          <h4 className="eyebrow">security alerts</h4>
          <ul className="prs alerts">
            {repo.alerts.map((a) => {
              const canMute = Boolean(csrf && repo.owner && repo.repo && a.id && ALERT_ID_RE.test(a.id));
              return (
                <li key={`${a.url}-${a.package}-${a.id ?? ""}`} className="alert-item">
                  <div className="alert-line">
                    <Link href={a.url} className="alert-title">{a.package}: {a.summary}{a.id ? ` (${a.id})` : ""}</Link>
                    <span className={`chip sev-${a.severity}`}>{a.severity}</span>
                    {a.source === "lockfile" && <span className="chip">lockfile</span>}
                    <StatusChip alert={a} />
                    {a.created_at && <span className="muted">open {agoText(now - a.created_at)}</span>}
                    {canMute && mutingId !== a.id && (
                      <button className="link-button alert-action" type="button" onClick={() => setMutingId(a.id)}>
                        Mute
                      </button>
                    )}
                  </div>
                  {a.returned && (
                    <div className="alert-meta muted small">
                      <span>{returnedText(a.returned)}</span>
                      {csrf && repo.owner && repo.repo && a.returned.alert_id && (
                        <button className="link-button small alert-action" type="button"
                                disabled={busyAlert === a.returned.alert_id}
                                onClick={() => deleteMute(a.returned.alert_id)}>
                          {busyAlert === a.returned.alert_id ? "Clearing…" : "Clear note"}
                        </button>
                      )}
                    </div>
                  )}
                  {canMute && mutingId === a.id && (
                    <MuteForm repo={repo} alert={a} csrf={csrf}
                              onCancel={() => setMutingId(null)}
                              onDone={() => { setMutingId(null); reload?.(); }} />
                  )}
                </li>
              );
            })}
          </ul>
        </>
      )}
      {mutedAlerts.length > 0 && (
        <div className="muted-alerts">
          <button className="link-button muted-toggle small" type="button" aria-expanded={showMuted}
                  onClick={() => setShowMuted((v) => !v)}>
            <span>{mutedAlerts.length} muted alert{mutedAlerts.length === 1 ? "" : "s"}</span>
            <span className="app-chev" aria-hidden="true">▸</span>
          </button>
          {showMuted && (
            <ul className="prs alerts alerts-muted">
              {mutedAlerts.map((a) => {
                const m = a.mute;
                const mid = m?.alert_id || a.id;
                const canUnmute = Boolean(csrf && repo.owner && repo.repo && mid);
                return (
                  <li key={`muted-${a.url}-${a.package}-${mid ?? ""}`} className="alert-item">
                    <div className="alert-line">
                      <Link href={a.url} className="alert-title">{a.package}: {a.summary}{a.id ? ` (${a.id})` : ""}</Link>
                      <span className="chip">{a.severity}</span>
                      {a.source === "lockfile" && <span className="chip">lockfile</span>}
                      <StatusChip alert={a} />
                      {canUnmute && (
                        <button className="link-button alert-action" type="button"
                                disabled={busyAlert === mid}
                                onClick={() => deleteMute(mid)}>
                          {busyAlert === mid ? "Unmuting…" : "Unmute"}
                        </button>
                      )}
                    </div>
                    {m && (
                      <div className="alert-meta muted small">
                        {m.note ? <>“{m.note}”. </> : null}
                        Muted {agoText(now - m.muted_at)} · {muteReturnLabel(m, now)}
                      </div>
                    )}
                  </li>
                );
              })}
            </ul>
          )}
        </div>
      )}
      {alertErr && <p className="form-error small" role="alert">{alertErr}</p>}
      {repo.owner && <Pipeline repo={repo} csrf={csrf} />}
      <p className="app-facts">
        <Link href={repo.url}>{repo.name} on GitHub</Link>
        {repo.main && <span className="mono">sha-{repo.main.sha}</span>}
        <span>{repo.merged.length} merged in 14 days{repo.merged.length ? `, ${byGate} by the gate` : ""}</span>
        <span>
          {repo.alerts == null
            ? "alerts unreadable"
            : (repo.alerts.length || mutedAlerts.length)
              ? ""
              : "no open alerts"}
        </span>
        {repo.check && <a href={`#/check/${encodeURIComponent(repo.check)}`}>health check: {repo.check}</a>}
        {csrf && fullName && !repo.configured && !confirmHide && (
          <button className="link-button" onClick={() => setConfirmHide(true)}>Hide from Apps</button>
        )}
      </p>
      {confirmHide && (
        <p className="small muted">
          Hide <strong>{fullName}</strong> from Apps? You can show it again in <a href="#/github">Settings, GitHub</a>.{" "}
          <button className="btn btn-small" disabled={hiding} onClick={hideRepo}>{hiding ? "Hiding…" : "Hide"}</button>{" "}
          <button className="link-button" disabled={hiding} onClick={() => setConfirmHide(false)}>Cancel</button>
        </p>
      )}
      {hideErr && <p className="form-error small" role="alert">{hideErr}</p>}
    </div>
  );
}

const lastChange = (repo) => {
  const t = tidyTitle(repo.main?.title) || `sha-${repo.main?.sha}`;
  return t.charAt(0).toUpperCase() + t.slice(1);
};

// One app as a row: its state in words, when it last changed, and the full
// track when opened.
function AppRow({ repo, state, now, open, onToggle, grouped, csrf, reload }) {
  // When it went live if we know, else when its newest change merged.
  const when = state.deployedAt ? `deployed ${agoText(now - state.deployedAt)}`
    : repo.main?.started_at ? `merged ${agoText(now - repo.main.started_at)}` : "";
  const summary = alertSummary(repo.alerts);
  return (
    <li id={`app-${repo.name}`} className={`app app-${state.tone}`}>
      <button className="app-row" aria-expanded={open} onClick={onToggle}>
        <span className={`dot dot-${state.tone}`} aria-hidden="true" />
        <span className="app-name">{repo.name}</span>
        <span className={`app-label ${grouped ? "app-where" : `st-${state.tone}`}`}>{grouped ? state.where : state.label}</span>
        {/* Up to date, the newest change says it all; how it ships sits in the label column. */}
        <span className="app-sentence">{grouped ? lastChange(repo) : state.sentence}</span>
        <span className="app-when">
          {summary && (
            <span className={summary.kind === "actionable" ? `chip sev-${summary.severity}` : "chip chip-unfixed"}>
              {summary.label}
            </span>
          )}
          {when}
          <span className="app-chev" aria-hidden="true">▸</span>
        </span>
      </button>
      {open && <Details repo={repo} now={now} csrf={csrf} reload={reload} />}
    </li>
  );
}

// What the pipeline did lately, newest first.
function Recent({ repos, now }) {
  const merges = recentMerges(repos);
  if (!merges.length) return null;
  return (
    <section className="group">
      <h2 className="eyebrow">recently merged</h2>
      <ul className="recent">
        {merges.map((m) => (
          <li key={`${m.repo}-${m.number}`}>
            <span className="recent-repo">{m.repo}</span>
            <Link href={m.url}>{m.title}</Link>
            <span className="muted">{isAuto(m.by) ? "automatically" : m.by ? `by ${m.by}` : ""}</span>
            <span className="muted recent-when">{agoText(now - m.merged_at)}</span>
          </li>
        ))}
      </ul>
    </section>
  );
}

// Per app: where its newest change is on the way to production, in words.
// Data is polled from GitHub by Argus. #/updates/<repo> opens one app.
export default function Updates({ updates, now, focus, csrf, reload }) {
  const [opened, setOpened] = useState(() => new Set(focus ? [focus] : []));
  const [lastFocus, setLastFocus] = useState(focus);
  if (focus !== lastFocus) {
    setLastFocus(focus);
    if (focus) setOpened((s) => new Set(s).add(focus));
  }
  useEffect(() => {
    if (focus) document.getElementById(`app-${focus}`)?.scrollIntoView({ block: "center" });
  }, [focus, updates?.last_success]);
  if (!updates?.enabled) {
    return (
      <section className="updates-head">
        <h1>See every update on its way.</h1>
        <p className="lede">
          Connect GitHub and this page follows each repo's changes: Dependabot's update PRs, CI,
          the merge, the build and its scan. Argus only reads, and nothing needs to reach it from
          the internet.
        </p>
        <div className="actions"><a className="btn btn-primary" href="#/github">Connect GitHub</a></div>
      </section>
    );
  }
  if (updates.last_success && !updates.repos.length) {
    return <p className="empty">Connected, with no repos to show yet. Choose some on the <a href="#/github">GitHub page</a>.</p>;
  }
  if (!updates.last_success) {
    return <p className="muted pad">{updates.last_error ? `GitHub poll failed: ${updates.last_error}` : "Polling GitHub…"}</p>;
  }
  const rows = updates.repos.map((repo) => ({ repo, state: lifecycle(repo) }));
  const states = rows.map((r) => r.state);
  const toggle = (name) => setOpened((s) => {
    const n = new Set(s);
    if (n.has(name)) n.delete(name); else n.add(name);
    return n;
  });
  return (
    <>
      <section className="updates-head">
        <h1>{lifecycleHeadline(states)}</h1>
        <p className="lede">
          Dependabot opens a PR for each new version. Each update is tested, merged, built and
          scanned on its own; only major versions wait for you. GitHub read{" "}
          {agoText(now - updates.last_success)} · <a href="#/github">GitHub settings</a>.
        </p>
      </section>
      {updates.last_error && (
        <p className="banner banner-warn">
          The last GitHub poll failed ({updates.last_error}); showing the one from {agoText(now - updates.last_success)}.
        </p>
      )}

      <PipelineBehind repos={updates.repos} csrf={csrf} />

      <Board rows={rows} />

      {GROUPS.map(([key, title, hint]) => {
        const list = rows.filter((r) => groupOf(r.state) === key);
        if (!list.length) return null;
        return (
          <section key={key} id={key === "done" ? "up-to-date" : undefined} className={`group group-${key}`}>
            <h2 className="eyebrow">{title} <span className="count">{list.length}</span></h2>
            <p className="group-hint">{hint}</p>
            <ul className="apps">
              {list.map(({ repo, state }) => (
                <AppRow key={repo.name} repo={repo} state={state} now={now} grouped={key === "done" && state.label === "Up to date"}
                        open={opened.has(repo.name)} onToggle={() => toggle(repo.name)} csrf={csrf} reload={reload} />
              ))}
            </ul>
          </section>
        );
      })}

      <Recent repos={updates.repos} now={now} />
    </>
  );
}

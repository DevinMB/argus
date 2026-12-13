import { useCallback, useEffect, useRef, useState } from "react";
import { send } from "../api.js";
import { companionsSummary } from "../lib.js";
import { UsageDiary } from "./Diary.jsx";

// Argus's own backup: an encrypted export, and restoring one.
function Backup({ session }) {
  const [mode, setMode] = useState(null); // null, "export" or "restore"
  const [password, setPassword] = useState("");
  const [phrase, setPhrase] = useState("");
  const [again, setAgain] = useState("");
  const [file, setFile] = useState(null);
  const [rpassword, setRpassword] = useState("");
  const [rphrase, setRphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState(null);
  const [error, setError] = useState(null);

  const take = async (e) => {
    e.preventDefault();
    setError(null); setMsg(null);
    if (phrase !== again) return setError("The two passphrases differ.");
    setBusy(true);
    try {
      const blob = await send("POST", "/api/export", { password, passphrase: phrase }, session.csrf);
      const url = URL.createObjectURL(new Blob([JSON.stringify(blob, null, 1)], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `argus-export-${new Date().toISOString().slice(0, 10)}.json`;
      a.click();
      URL.revokeObjectURL(url);
      setPassword(""); setPhrase(""); setAgain(""); setMode(null);
      setMsg("Exported. Keep the file somewhere other than this host, and the passphrase somewhere other than the file.");
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };
  const restore = async (e) => {
    e.preventDefault();
    setError(null); setMsg(null);
    setBusy(true);
    try {
      const data = await file.text();
      const out = await send("POST", "/api/import", { password: rpassword, data, passphrase: rphrase }, session.csrf);
      setRpassword(""); setRphrase(""); setMode(null);
      setMsg(`Restored ${out.hosts} host(s) and ${out.secrets} secret(s).${out.restart ? " Restart Argus to use the restored certificate." : ""} Sign in with the restored install's password.`);
      setTimeout(() => window.location.reload(), 4000);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  };
  return (
    <div className="panel">
      <h2 className="eyebrow">Back up Argus</h2>
      <p className="muted">
        One encrypted file with Argus's settings, secrets, hosts and certificate, so a new install
        carries on where this one stopped.
      </p>
      {!mode && (
        <div className="actions">
          <button className="btn" onClick={() => { setError(null); setMsg(null); setMode("export"); }}>Export backup…</button>
          <button className="btn btn-quiet" onClick={() => { setError(null); setMsg(null); setMode("restore"); }}>Restore from export…</button>
        </div>
      )}
      {mode === "export" && (
        <form onSubmit={take} className="form-grid settings-subform">
          <label className="field"><span>Admin password</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" required autoFocus /></label>
          <label className="field"><span>A passphrase for the file</span>
            <input type="password" value={phrase} onChange={(e) => setPhrase(e.target.value)} autoComplete="new-password" minLength={12} required /></label>
          <label className="field"><span>The passphrase again</span>
            <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" required /></label>
          <div className="actions wide">
            <button className="btn btn-primary" disabled={busy}>{busy ? "Exporting…" : "Export"}</button>
            <button type="button" className="btn btn-quiet" disabled={busy} onClick={() => { setMode(null); setError(null); }}>Cancel</button>
          </div>
          <input type="text" name="username" value="admin" autoComplete="username" readOnly hidden />
        </form>
      )}
      {mode === "restore" && (
        <form onSubmit={restore} className="form-grid settings-subform">
          <label className="field"><span>Admin password</span>
            <input type="password" value={rpassword} onChange={(e) => setRpassword(e.target.value)} autoComplete="current-password" required autoFocus /></label>
          <label className="field"><span>Export file</span>
            <input type="file" accept="application/json,.json" onChange={(e) => setFile(e.target.files[0])} required /></label>
          <label className="field"><span>Its passphrase</span>
            <input type="password" value={rphrase} onChange={(e) => setRphrase(e.target.value)} autoComplete="off" required /></label>
          <p className="small st-failing wide">This replaces this install's settings, secrets and hosts.</p>
          <div className="actions wide">
            <button className="btn" disabled={busy}>{busy ? "Restoring…" : "Restore"}</button>
            <button type="button" className="btn btn-quiet" disabled={busy} onClick={() => { setMode(null); setError(null); setRpassword(""); }}>Cancel</button>
          </div>
          <input type="text" name="username" value="admin" autoComplete="username" readOnly hidden />
        </form>
      )}
      {msg && <p className="form-ok" role="status">{msg}</p>}
      {error && <p className="form-error" role="alert">{error}</p>}
    </div>
  );
}

// The admin account and who may view the dashboard.
const UPDATE = { waiting: "Asking the companion on Argus's machine…", running: "Updating: Argus restarts and comes back in a minute or two…",
  ok: "Updated", failed: "The update failed", rolled_back: "Rolled back" };

// Each host's companion, under Argus's own version: they update themselves
// after Argus does, so only the ones behind are listed, each with why.
function Companions({ rows }) {
  if (!rows.length) return null;
  const { line, ok, behind } = companionsSummary(rows);
  return (
    <div className="companions">
      <h3 className="small">Companions</h3>
      <p className={`small${ok ? " st-up" : ""}`}>{line}</p>
      {behind.length > 0 && (
        <ul className="small companion-list">
          {behind.map((r) => (
            <li key={r.name}>
              <a href={`#/hosts?host=${encodeURIComponent(r.name)}`}>{r.name}</a>{" "}
              <span className="mono muted">{r.version ?? "unknown"}</span>{" "}
              <span className={r.reinstall ? "st-failing" : "muted"}>{r.why}</span>
              {r.reinstall && <> (<a href={`#/hosts?host=${encodeURIComponent(r.name)}`}>Reinstall on its page</a>)</>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// Argus's own version, what is new, and Update Argus (done by the companion on
// Argus's machine, which puts the old version back if the new one is unhealthy).
function ArgusVersion({ session, onUpdating }) {
  const [v, setV] = useState(null);
  const [error, setError] = useState(null);
  const [checking, setChecking] = useState(false);
  const [checkMsg, setCheckMsg] = useState(null);
  const [restarting, setRestarting] = useState(false);
  const startCommit = useRef(null);
  const busy = ["waiting", "running"].includes(v?.update?.state);
  const watching = busy || restarting;

  const load = useCallback(() => send("GET", "/api/argus/version").then((next) => {
    setV(next);
    setError(null);
    const nextBusy = ["waiting", "running"].includes(next?.update?.state);
    if (nextBusy) {
      startCommit.current ||= next.current;
      onUpdating?.(true);
    }
    if (startCommit.current && next.current && next.current !== startCommit.current) {
      window.location.reload();
      return;
    }
    if (!nextBusy) {
      setRestarting(false);
      onUpdating?.(false);
      startCommit.current = null;
    }
  }, (e) => {
    if (watching && (!e.status || e.status >= 502)) {
      setRestarting(true);
      setError(null);
    } else {
      setError(e.message);
    }
  }), [watching, onUpdating]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => {
    if (!watching) return undefined;
    const t = setInterval(load, 3000); // Argus restarts mid-way: keep asking
    return () => clearInterval(t);
  }, [watching, load]);

  if (!v) return null;

  const checkNow = async () => {
    setChecking(true);
    setError(null);
    setCheckMsg(null);
    try {
      const next = await send("POST", "/api/argus/version/check", {}, session.csrf);
      setV(next);
      if (next.error) {
        setCheckMsg(null);
      } else if (next.up_to_date) {
        setCheckMsg(next.released
          ? `Checked just now: ${next.version} is the newest.`
          : "Checked just now: up to date.");
      } else if (next.behind > 0) {
        setCheckMsg(next.released
          ? `Checked just now: ${next.latest} is out.`
          : `Checked just now: ${next.behind} change${next.behind === 1 ? "" : "s"} ahead.`);
      } else {
        setCheckMsg("Checked just now.");
      }
    } catch (e) {
      setError(e.message);
    } finally {
      setChecking(false);
    }
  };

  const startUpdate = async () => {
    setError(null);
    setCheckMsg(null);
    startCommit.current = v.current;
    onUpdating?.(true);
    try {
      setV(await send("POST", "/api/argus/update", {}, session.csrf));
    } catch (e) {
      onUpdating?.(false);
      startCommit.current = null;
      setError(e.message);
    }
  };

  const u = v.update;
  const fresh = u && u.state !== "waiting" && u.state !== "running" && Date.now() / 1000 - (u.finished ?? u.at) < 86400;
  return (
    <div className="panel" id="version">
      <h2 className="eyebrow">Argus and companions</h2>
      <p>
        {v.released ? <>Running Argus <strong>{v.version}</strong>.</>
          : <>Running a development build, <span className="mono">{v.current.slice(0, 7)}</span>.</>}{" "}
        {v.up_to_date ? <span className="st-up">Up to date.</span>
          : v.behind > 0 ? <strong>{v.released
            ? `${v.latest} is out (${v.behind} release${v.behind === 1 ? "" : "s"} since yours).`
            : `${v.behind} change${v.behind === 1 ? "" : "s"} since this build.`}</strong>
          : v.error ? <span className="muted">{v.error}.</span> : null}
      </p>
      {v.major && (
        <p className="small">
          Argus {v.major} is out. A new major version can need something from you, so it does not
          arrive by Update Argus: read{" "}
          {/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(v.repo ?? "") && /^\d+\.\d+\.\d+$/.test(v.major)
            ? <a href={`https://github.com/${v.repo}/releases/tag/v${v.major}`} target="_blank" rel="noopener noreferrer">its release notes</a>
            : "its release notes"}
          , then change the image in your compose.yml to <code>:{v.major.split(".")[0]}</code>.
        </p>
      )}
      {v.pinned && v.behind > 0 && (
        <p className="small muted">
          Your compose.yml pins <code>{v.image.split("/").pop()}</code>, so pulling gets the same release.
          Use <code>:{v.version.split(".")[0]}</code> to get each new {v.version.split(".")[0]}.x release.
        </p>
      )}
      {v.changes.length > 0 && (
        <ul className="changes small">{v.changes.map((c, i) => <li key={i}>{c}</li>)}</ul>
      )}
      {restarting ? (
        <p className="small" role="status">Argus is restarting; this page reloads when it is back.</p>
      ) : (busy || fresh) && (
        <p className={`small ${u.state === "ok" ? "st-up" : busy ? "" : "st-failing"}`} role="status">
          {UPDATE[u.state]}{u.summary && !busy ? `: ${u.summary.replace(/^updated;\s*/i, "")}` : ""}</p>
      )}
      {session?.signed_in && v.behind > 0 && !v.pinned && !watching && (v.host ? (
        <div className="actions">
          <button className="btn btn-primary" onClick={startUpdate}>Update Argus</button>
          <span className="muted small">The companion on {v.host} pulls it and restarts Argus; if the new one is not healthy within 3 minutes, the old one comes back.</span>
        </div>
      ) : (
        <>
          <p className="small muted">Add Argus's machine as a host to update from here. Until then, run this beside Argus's compose.yml:</p>
          <pre className="snippet command">docker compose pull && docker compose up -d</pre>
        </>
      ))}
      {session?.signed_in && (
        <p className="small">
          <button className="link-button small" disabled={checking || watching} onClick={checkNow}>
            {checking ? "Checking…" : "Check now"}
          </button>
          {checkMsg && <> <span className="muted" role="status">{checkMsg}</span></>}
        </p>
      )}
      <Companions rows={v.companions ?? []} />
      {error && <p className="form-error" role="alert">{error}</p>}
    </div>
  );
}

export default function Account({ session, onSession, onDiary, onUpdating }) {
  const [pwOpen, setPwOpen] = useState(false);
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [pwBusy, setPwBusy] = useState(false);
  const [pwMsg, setPwMsg] = useState(null);
  const [pwError, setPwError] = useState(null);
  const [accessError, setAccessError] = useState(null);

  const change = async (e) => {
    e.preventDefault();
    setPwBusy(true);
    setPwError(null);
    setPwMsg(null);
    try {
      onSession(await send("POST", "/api/password", { current, new: next }, session.csrf));
      setCurrent("");
      setNext("");
      setPwOpen(false);
      setPwMsg("Password changed. Other browsers are signed out.");
    } catch (err) {
      setPwError(err.message);
    } finally {
      setPwBusy(false);
    }
  };

  const toggleAccess = async (checked) => {
    setAccessError(null);
    try {
      onSession(await send("PUT", "/api/access", { view_requires_login: checked }, session.csrf));
    } catch (err) {
      setAccessError(err.message);
    }
  };

  const signOut = async () => {
    setAccessError(null);
    try {
      onSession(await send("POST", "/api/logout", {}, session.csrf));
    } catch (err) {
      setAccessError(err.message);
    }
  };

  return (
    <section className="settings">
      <div className="settings-head">
        <h1>Account</h1>
        <button className="btn btn-small" onClick={signOut}>Sign out</button>
      </div>

      <ArgusVersion session={session} onUpdating={onUpdating} />

      <div className="panel">
        <h2 className="eyebrow">Who can see the dashboard</h2>
        <label className="toggle">
          <input type="checkbox" checked={session.view_requires_login}
                 onChange={(e) => toggleAccess(e.target.checked)} />
          <span>
            <strong>Require sign-in to view</strong>
            <small>
              On (the default): everything needs the password, apart from /metrics for Prometheus and the timers' reports.
              Off: anyone who can reach Argus sees the checks and each host's containers, address and pending security updates;
              only changes need the password. Good for a wall display on a network you trust.
            </small>
          </span>
        </label>
        {accessError && <p className="form-error" role="alert">{accessError}</p>}
      </div>

      <div className="panel">
        <h2 className="eyebrow">Admin password</h2>
        <p className="muted">Change the password that signs into Argus. Other browsers are signed out at once.</p>
        {!pwOpen ? (
          <div className="actions">
            <button className="btn" onClick={() => { setPwOpen(true); setPwMsg(null); setPwError(null); }}>Change password…</button>
          </div>
        ) : (
          <form className="form-grid settings-subform" onSubmit={change}>
            <label className="field">
              <span>Current password</span>
              <input type="password" value={current} onChange={(e) => setCurrent(e.target.value)}
                     autoComplete="current-password" required autoFocus />
            </label>
            <label className="field">
              <span>New password</span>
              <input type="password" value={next} onChange={(e) => setNext(e.target.value)}
                     autoComplete="new-password" minLength={10} required />
              <small>At least 10 characters.</small>
            </label>
            <div className="actions wide">
              <button className="btn btn-primary" disabled={pwBusy}>{pwBusy ? "Saving…" : "Save password"}</button>
              <button type="button" className="btn btn-quiet" disabled={pwBusy}
                      onClick={() => { setPwOpen(false); setPwError(null); setCurrent(""); setNext(""); }}>Cancel</button>
            </div>
            <input type="text" name="username" value="admin" autoComplete="username" readOnly hidden />
          </form>
        )}
        {pwMsg && <p className="form-ok" role="status">{pwMsg}</p>}
        {pwError && <p className="form-error" role="alert">{pwError}</p>}
      </div>

      <Backup session={session} />

      <UsageDiary session={session} onChange={onDiary} />

      <div className="panel panel-danger-soft">
        <h2 className="eyebrow">Leave Argus</h2>
        <p className="muted">Take your stacks with you, remove Argus from every host, and keep a way back with an export.</p>
        <div className="actions"><a className="btn btn-quiet-danger" href="#/leave">Leave Argus</a></div>
      </div>
    </section>
  );
}

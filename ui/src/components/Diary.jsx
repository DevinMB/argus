import { useCallback, useEffect, useState } from "react";
import { send } from "../api.js";
import { flush, record } from "../diary.js";

const day = 86400;

function dateText(t) {
  return new Date(t * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}

// Settings, Account: turn the diary on or off, make its read token, take a copy.
export function UsageDiary({ session, onChange }) {
  const [v, setV] = useState(null);
  const [token, setToken] = useState(null);
  const [error, setError] = useState(null);
  const load = useCallback(() => send("GET", "/api/usage").then(setV, (e) => setError(e.message)), []);
  useEffect(() => { load(); }, [load]);

  const act = async (fn) => {
    setError(null);
    try {
      const out = await fn();
      if (out && "on" in out) { setV(out); onChange?.(out.on); }
    } catch (e) {
      setError(e.message);
    }
  };
  const download = () => act(async () => {
    await flush();
    const data = await send("GET", "/api/usage/events?limit=20000");
    const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 1)], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `argus-diary-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  if (!v) return null;
  const left = v.on ? Math.max(1, Math.ceil((v.until - Date.now() / 1000) / day)) : 0;
  return (
    <div className="panel">
      <h2 className="eyebrow">Usage diary</h2>
      <p className="muted">
        For a few weeks, Argus writes down how you use it: the pages you open and for how long, the changes
        you make and how they went, every error it shows you, and the notes you leave with the Note button.
        Never what you type into a form, a password or a secret. It stays in Argus, turns itself off after{" "}
        {v.days} days, and forgets everything 30 days after that.
      </p>
      {v.on ? (
        <p>
          <strong>On</strong> since {dateText(v.started)}, {left} day{left === 1 ? "" : "s"} left (until {dateText(v.until)}).{" "}
          {v.entries} entr{v.entries === 1 ? "y" : "ies"}, {v.notes} note{v.notes === 1 ? "" : "s"}.
        </p>
      ) : v.until ? (
        <p>Off since {dateText(v.until)}. {v.entries} entries kept until {dateText(v.forget_at)}.</p>
      ) : null}
      <div className="actions">
        {v.on
          ? <button className="btn" onClick={() => act(() => send("PUT", "/api/usage", { on: false }, session.csrf))}>Turn off</button>
          : <button className="btn" onClick={() => act(() => send("PUT", "/api/usage", { on: true, days: v.days }, session.csrf))}>
              Keep a diary for {v.days} days</button>}
        {v.entries > 0 && <button className="btn btn-quiet" onClick={download}>Download it</button>}
        <button className="btn btn-quiet" onClick={() => act(async () => {
          const out = await send("POST", "/api/usage/token", {}, session.csrf);
          setToken(out.token);
          return { ...v, token: true };
        })}>{v.token ? "Make a new read token" : "Make a read token"}</button>
        {v.entries > 0 && (
          <button className="btn btn-quiet-danger" onClick={() => {
            if (window.confirm("Delete every diary entry and the read token?")) act(() => send("DELETE", "/api/usage", undefined, session.csrf));
          }}>Delete entries</button>)}
      </div>
      {token && (
        <div>
          <p>
            The read token, shown once. Whoever has it can read this diary and nothing else, with{" "}
            <code>Authorization: Bearer …</code> on <code>/api/usage/events</code>. A new token replaces it.
          </p>
          <pre className="snippet command">{token}</pre>
        </div>
      )}
      {error && <p className="form-error" role="alert">{error}</p>}
    </div>
  );
}

// On every page while the diary is on: write down a thought where it happens.
export function NoteButton() {
  const [open, setOpen] = useState(false);
  const [text, setText] = useState("");
  const [saved, setSaved] = useState(false);
  const save = (e) => {
    e.preventDefault();
    if (!text.trim()) return;
    record("note", { detail: text.trim() });
    flush();
    setText("");
    setOpen(false);
    setSaved(true);
    setTimeout(() => setSaved(false), 2500);
  };
  return (
    <div className="diary-note">
      {open ? (
        <form className="panel" onSubmit={save}>
          <label className="field">
            <span>A note for the usage diary</span>
            <textarea rows={3} value={text} onChange={(e) => setText(e.target.value)} maxLength={2000} autoFocus
                      placeholder="What were you trying to do? What got in the way?" />
            <small>Saved with this page. No passwords or secrets, please.</small>
          </label>
          <div className="actions">
            <button className="btn">Save note</button>
            <button type="button" className="btn btn-quiet" onClick={() => setOpen(false)}>Cancel</button>
          </div>
        </form>
      ) : (
        <button className="btn btn-quiet" onClick={() => setOpen(true)} aria-label="Write a note for the usage diary">
          {saved ? "Noted" : "Note"}
        </button>
      )}
    </div>
  );
}

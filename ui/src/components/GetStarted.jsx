import { useEffect, useRef, useState } from "react";
import { send } from "../api.js";
import { safeHashHref } from "../lib.js";

// The first-run checklist: one next step at a time, each with why it matters.
export default function GetStarted({ start, session, onWatch, onAddCheck, reload }) {
  const [picked, setPicked] = useState(null);
  const [all, setAll] = useState(false);
  if (!start || start.done === start.steps.length) return null;
  const show = (hidden) => send("PUT", "/api/start", { hidden }, session?.csrf).then(reload, () => {});
  // Hidden is never a dead end: one line stays, to bring it back.
  if (start.hidden) {
    return session?.signed_in ? (
      <p className="start-hidden muted small">
        Get started, {start.done} of {start.steps.length} done.{" "}
        <button className="link-button" onClick={() => show(false)}>Show the checklist</button>
      </p>
    ) : null;
  }
  // The next undone step is open; any other opens when its title is pressed.
  const next = start.steps.find((s) => s.key === picked && !s.done) ?? start.steps.find((s) => !s.done);
  const hide = () => show(true);
  // Once the first step is done the page belongs to the checks: the list
  // folds to one line with the next step, and opens again when asked.
  if (start.done > 0 && !all) {
    return (
      <section className="start start-compact panel" aria-label="Get started">
        <strong>Get started</strong>
        <span className="muted small">{start.done} of {start.steps.length} done</span>
        <span className="bar" aria-hidden="true">
          <span className="fill-up" style={{ width: `${(100 * start.done) / start.steps.length}%` }} />
        </span>
        <span className="start-next-line">Next: <strong>{next.title}</strong>.{" "}
          {next.key === "checks"
            ? <button className="link-button" onClick={onAddCheck}>{next.action}</button>
            : safeHashHref(next.href) && <a href={safeHashHref(next.href)}>{next.action}</a>}</span>
        <span className="start-links small">
          <button className="link-button" aria-expanded="false" onClick={() => setAll(true)}>Show all steps</button>
          {session?.signed_in && <button className="link-button" onClick={hide}>Hide for now</button>}
        </span>
      </section>
    );
  }
  return (
    <section className="start panel" aria-label="Get started">
      <div className="start-head">
        <h2>Get started</h2>
        <span className="muted small">{start.done} of {start.steps.length} done</span>
        {start.done > 0 && <button className="link-button small" onClick={() => setAll(false)}>Show less</button>}
        {session?.signed_in && <button className="link-button small" onClick={hide}>Hide for now</button>}
      </div>
      <span className="bar" aria-hidden="true">
        <span className="fill-up" style={{ width: `${(100 * start.done) / start.steps.length}%` }} />
      </span>
      <ol className="start-steps">
        {start.steps.map((s) => (
          <li key={s.key} className={s.done ? "start-done" : s === next ? "start-next" : ""}>
            <span className={`dot dot-${s.done ? "up" : s === next ? "accent" : "unknown"}`} />
            <div>
              <button className="link-button start-title" onClick={() => setPicked(s.key)} disabled={s.done}
                      aria-expanded={s === next}>
                <strong>{s.title}</strong>
              </button>
              {s === next && (
                <>
                  <p className="muted">{s.why}</p>
                  {s.key === "checks" && start.suggestions.length > 0 && (
                    <ul className="host-list suggest">
                      {start.suggestions.slice(0, 6).map((g) => (
                        <li key={`${g.host}-${g.port}`}>
                          <span className="dot dot-unknown" />
                          <span className="host-item">{g.container} <span className="muted mono">:{g.port} on {g.host}</span></span>
                          <button className="btn" onClick={() => onWatch(g.check)}>Watch</button>
                        </li>
                      ))}
                    </ul>
                  )}
                  <div className="actions">
                    {s.key === "checks"
                      ? <button className="btn btn-primary" onClick={onAddCheck}>{start.suggestions.length ? "Add something else" : s.action}</button>
                      : safeHashHref(s.href) && <a className="btn btn-primary" href={safeHashHref(s.href)}>{s.action}</a>}
                  </div>
                </>
              )}
            </div>
          </li>
        ))}
      </ol>
    </section>
  );
}

// The checklist on every other page while setup is unfinished: where you are,
// what is next, and a way back. When a step gets done here, it says so.
export function SetupBar({ start, session, view }) {
  const before = useRef(null);
  const [justDone, setJustDone] = useState(null);
  useEffect(() => {
    if (!start) return;
    const done = new Set(start.steps.filter((s) => s.done).map((s) => s.key));
    if (before.current) {
      const fresh = start.steps.find((s) => done.has(s.key) && !before.current.has(s.key));
      if (fresh) setJustDone(fresh.title);
    }
    before.current = done;
  }, [start]);
  if (!session?.signed_in || !start || start.hidden || view === "checks") return null;
  const next = start.steps.find((s) => !s.done);
  if (!next && !justDone) return null;
  const here = next && (next.href ?? "").split("?")[0] === `#/${view}`;
  return (
    <p className={`banner setup-bar ${justDone ? "setup-bar-done" : ""}`} role="status">
      {justDone && <span><span className="st-up">Done:</span> {justDone}. </span>}
      {next ? (
        <span>
          Setup, {start.done} of {start.steps.length}. {here ? "This page: " : "Next: "}<strong>{next.title}</strong>.{" "}
          {!here && safeHashHref(next.href) && next.key !== "checks" && <a href={safeHashHref(next.href)}>{next.action}</a>}
          {(here || next.key === "checks") && <a href="#">Back to the checklist</a>}
        </span>
      ) : <span>Setup is complete. <a href="#">Home</a></span>}
    </p>
  );
}

// "12 of 15 services watched · 4 of 4 hosts reporting · 9 of 10 stacks from git"
export function coverageLine(c) {
  if (!c || !c.hosts) return null;
  const parts = [];
  if (c.services) parts.push(`${c.watched} of ${c.services} published service${c.services === 1 ? "" : "s"} watched`);
  parts.push(`${c.reporting} of ${c.hosts} host${c.hosts === 1 ? "" : "s"} reporting`);
  if (c.stacks) parts.push(`${c.deployed} of ${c.stacks} stack${c.stacks === 1 ? "" : "s"} deployed from git`);
  return parts.join(" · ");
}

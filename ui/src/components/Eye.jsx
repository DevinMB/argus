import { useEffect, useId, useState } from "react";
import { gazeAt, wanderGaze } from "../lib.js";

// Argus Panoptes, the watchman with a hundred eyes, drawn the way Greek vase
// painters drew eyes: an almond with a flick at each corner, a ringed iris and a
// brow. While everything is up it looks around and blinks now and then. When a
// check goes down it looks at that check's red tick; with several, it blinks and
// looks from one to the next. With reduced motion it holds still.
const ALMOND = "M62 100 Q100 71 138 100 Q100 127 62 100 Z";
const BLINK = 150; // ms the lid stays shut

function stillPreferred() {
  return typeof window !== "undefined" && !!window.matchMedia?.("(prefers-reduced-motion: reduce)").matches;
}

export default function Eye({ angles }) {
  const clip = useId();
  const [look, setLook] = useState({ x: 0, y: 0 });
  const [shut, setShut] = useState(false);
  const key = angles.map((a) => a.toFixed(3)).join(",");

  useEffect(() => {
    if (stillPreferred()) {
      setShut(false);
      setLook(angles.length ? gazeAt(angles[0]) : { x: 0, y: 0 });
      return undefined;
    }
    const timers = new Set();
    const later = (ms, fn) => {
      const id = setTimeout(() => { timers.delete(id); fn(); }, ms);
      timers.add(id);
    };
    // Shut, move while shut if asked, open again.
    const blink = (whileShut) => {
      setShut(true);
      later(BLINK / 2, () => whileShut?.());
      later(BLINK, () => setShut(false));
    };
    let i = 0;
    const gaze = () => {
      if (angles.length > 1) {
        const next = angles[i++ % angles.length];
        blink(() => setLook(gazeAt(next)));
        later(1700, gaze);
      } else if (angles.length === 1) {
        // Stares at it, with a small twitch now and then so it reads as alive.
        setLook(gazeAt(angles[0], i++ % 4 === 3 ? 0.75 : 1));
        later(1500, gaze);
      } else {
        setLook(wanderGaze(Math.random));
        later(1300 + Math.random() * 2700, gaze);
      }
    };
    const blinks = () => later(2600 + Math.random() * 4400, () => { blink(); blinks(); });
    gaze();
    if (angles.length < 2) blinks();
    return () => timers.forEach(clearTimeout);
  }, [key]); // angles only matter through key: a new array each poll must not restart it

  const alarmed = angles.length > 0;
  return (
    <g className={`argus-eye${alarmed ? " alarmed" : ""}`} aria-hidden="true">
      <path className="eye-brow" d="M64 83 Q100 58 136 83" />
      <g className={`eye-ball${shut ? " shut" : ""}`}>
        <defs><clipPath id={clip}><path d={ALMOND} /></clipPath></defs>
        <path className="eye-white" d={ALMOND} />
        <g clipPath={`url(#${clip})`}>
          <g className="eye-iris" style={{ transform: `translate(${look.x}px, ${look.y}px)` }}>
            <circle className="iris" cx="100" cy="100" r="13" />
            <circle className="iris-ring" cx="100" cy="100" r="9" />
            <circle className="pupil" cx="100" cy="100" r="5.2" />
            <circle className="glint" cx="103.5" cy="96" r="1.9" />
          </g>
        </g>
        <path className="eye-lid" d={ALMOND} />
        <path className="eye-flick" d="M62 100 L54 102 M138 100 L148 95" />
      </g>
    </g>
  );
}

import { useEffect, useId, useState } from "react";
import { gazeAt, wanderGaze } from "../lib.js";

// Argus Panoptes, the watchman with a hundred eyes, drawn as a carved sentinel
// crest: a dark geometric almond, three tapered crown rays above, and a glowing
// reticle core. While everything is up it scans calmly and blinks now and then.
// When a check has issues (failing or down) it turns red and looks at that
// check's tick; with several (3+), it narrows into an angry scowl as it scans
// from one to the next. With reduced motion it holds still.
const ALMOND = "M58 95 Q100 66 142 95 Q100 124 58 95 Z";
const ALMOND_MAD = "M58 95 Q100 76 142 95 Q100 121 58 95 Z";
const BEVEL = "M66 95 Q100 73 134 95 Q100 117 66 95 Z";
const BEVEL_MAD = "M66 95 Q100 81 134 95 Q100 115 66 95 Z";
const BLINK = 140; // ms the shutter stays shut
const MAD_AT = 3; // this many problem checks puts the eye into a furrowed scowl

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
    // Close, shift gaze while shut if asked, open again.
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
        later(angles.length >= MAD_AT ? 1300 : 1800, gaze);
      } else if (angles.length === 1) {
        // Steady lock on the problem tick.
        setLook(gazeAt(angles[0], 0.95));
      } else {
        setLook(wanderGaze(Math.random));
        later(1800 + Math.random() * 2800, gaze);
      }
    };
    const blinks = () => later(3200 + Math.random() * 4800, () => { blink(); blinks(); });
    gaze();
    if (angles.length < 2) blinks();
    return () => timers.forEach(clearTimeout);
  }, [key]); // angles only matter through key: a new array each poll must not restart it

  const alarmed = angles.length > 0;
  const mad = angles.length >= MAD_AT;
  const almond = mad ? ALMOND_MAD : ALMOND;
  const bevel = mad ? BEVEL_MAD : BEVEL;
  return (
    <g className={`argus-eye${alarmed ? " alarmed" : ""}${mad ? " mad" : ""}`} aria-hidden="true">
      <g className="eye-crown">
        <path className="eye-ray eye-ray-c" d="M100 58 L97.5 75.5 L102.5 75.5 Z" />
        <path className="eye-ray eye-ray-l" d="M71.5 64.5 L81.5 79.5 L86 76.5 Z" />
        <path className="eye-ray eye-ray-r" d="M128.5 64.5 L118.5 79.5 L114 76.5 Z" />
      </g>
      <path className="eye-scowl" d="M64 78 L100 87 L136 78" />
      <g className={`eye-ball${shut ? " shut" : ""}`}>
        <defs><clipPath id={clip}><path d={almond} /></clipPath></defs>
        <path className="eye-well" d={almond} />
        <path className="eye-bevel" d={bevel} />
        <g clipPath={`url(#${clip})`}>
          <g className="eye-iris" style={{ transform: `translate(${look.x}px, ${look.y}px)` }}>
            <circle className="eye-glow" cx="100" cy="95" r="16.5" />
            <circle className="iris" cx="100" cy="95" r="12" />
            <path className="iris-ticks" d="M100 79.5 L100 83.5 M100 106.5 L100 110.5 M84.5 95 L88.5 95 M111.5 95 L115.5 95" />
            <circle className="iris-ring" cx="100" cy="95" r="7.5" />
            <path className="eye-core" d="M100 89 L105.5 95 L100 101 L94.5 95 Z" />
            <circle className="eye-pin" cx="100" cy="95" r="1.6" />
          </g>
        </g>
        <path className="eye-lid" d={almond} />
        <path className="eye-wings" d="M52 95 L58 95 M142 95 L148 95" />
      </g>
    </g>
  );
}

import { useEffect, useState } from "react";

const GLYPHS = "01ABCDEF#%*+";

export default function DecryptReveal({ text, className = "" }) {
  const [display, setDisplay] = useState(text);

  useEffect(() => {
    if (!text) {
      setDisplay("");
      return undefined;
    }
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      setDisplay(text);
      return undefined;
    }

    let frame = 0;
    const totalFrames = 14;
    const id = setInterval(() => {
      frame += 1;
      const revealCount = Math.floor((frame / totalFrames) * text.length);
      const next = text
        .split("")
        .map((ch, idx) => {
          if (ch === " " || idx < revealCount) return ch;
          return GLYPHS[Math.floor(Math.random() * GLYPHS.length)];
        })
        .join("");
      setDisplay(next);
      if (frame >= totalFrames) {
        clearInterval(id);
        setDisplay(text);
      }
    }, 24);

    return () => clearInterval(id);
  }, [text]);

  return <span className={className}>{display}</span>;
}

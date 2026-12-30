import { useEffect, useRef } from "react";

export default function SpaceStars() {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const prefersReducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let animId = 0;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);
    const pointer = { x: -9999, y: -9999 };

    const STAR_COUNT = 260;
    const stars = Array.from({ length: STAR_COUNT }, () => {
      const z = 0.2 + Math.random() * 0.8;
      return {
        x: Math.random() * width,
        y: Math.random() * height,
        z,
        r: 0.6 + z * 1.5,
        speed: 0.14 + z * 0.36,
        alpha: 0.35 + z * 0.55,
        phase: Math.random() * Math.PI * 2,
      };
    });

    const handleResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    const handlePointerMove = (e) => {
      pointer.x = e.clientX;
      pointer.y = e.clientY;
    };
    const handlePointerLeave = () => {
      pointer.x = -9999;
      pointer.y = -9999;
    };

    window.addEventListener("resize", handleResize);
    window.addEventListener("pointermove", handlePointerMove);
    window.addEventListener("pointerleave", handlePointerLeave);

    const drawFrame = (t) => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < stars.length; i += 1) {
        const s = stars[i];
        if (!prefersReducedMotion) {
          s.x -= s.speed;
          s.y -= s.speed * 0.38;
          if (s.x < -4) s.x = width + 4;
          if (s.y < -4) s.y = height + 4;
        }

        // Subtle force-field interaction near pointer
        let drawX = s.x;
        let drawY = s.y;
        const dx = s.x - pointer.x;
        const dy = s.y - pointer.y;
        const dist = Math.hypot(dx, dy);
        let boost = 0;
        if (!prefersReducedMotion && dist < 140 && dist > 0) {
          const force = (1 - dist / 140) * 12 * s.z;
          drawX += (dx / dist) * force;
          drawY += (dy / dist) * force;
          boost = (1 - dist / 140) * 0.25;
        }

        const twinkle = prefersReducedMotion
          ? 1
          : 0.65 + 0.35 * Math.sin(t * 0.0022 + s.phase);

        ctx.beginPath();
        ctx.arc(drawX, drawY, s.r, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(9, 9, 11, ${Math.min(0.88, s.alpha * twinkle * 0.72 + boost)})`;
        ctx.fill();
      }

      if (!prefersReducedMotion) {
        animId = requestAnimationFrame(drawFrame);
      }
    };

    animId = requestAnimationFrame(drawFrame);
    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener("resize", handleResize);
      window.removeEventListener("pointermove", handlePointerMove);
      window.removeEventListener("pointerleave", handlePointerLeave);
    };
  }, []);

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="pointer-events-none fixed inset-0 z-0"
    />
  );
}

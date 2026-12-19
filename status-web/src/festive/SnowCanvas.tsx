import { useEffect, useRef } from "react";
import type { StatusTheme } from "../theme";
import { prefersReducedMotion } from "./season";

type Flake = {
  x: number;
  y: number;
  r: number;
  vy: number;
  drift: number;
  phase: number;
  alpha: number;
};

const MAX_DPR = 2;

function flakeCount(width: number, density: number): number {
  // ~1 flake per 12px of width, capped so 4K screens stay cheap.
  return Math.round(Math.min(140, Math.max(36, width / 12)) * density);
}

function spawn(width: number, height: number, randomY: boolean): Flake {
  const r = 1 + Math.random() * 2.4;
  return {
    x: Math.random() * width,
    y: randomY ? Math.random() * height : -r * 2,
    r,
    // Bigger flakes fall a bit faster: cheap parallax.
    vy: 18 + r * 14 + Math.random() * 10,
    drift: 6 + Math.random() * 14,
    phase: Math.random() * Math.PI * 2,
    alpha: 0.35 + Math.random() * 0.5,
  };
}

export function SnowCanvas({
  theme,
  density = 1,
  opacity = 1,
}: {
  theme: StatusTheme;
  density?: number;
  opacity?: number;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas || prefersReducedMotion()) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const color = theme === "dark" ? "255, 255, 255" : "120, 146, 178";
    let width = 0;
    let height = 0;
    let flakes: Flake[] = [];
    let raf = 0;
    let last = 0;

    const resize = () => {
      const dpr = Math.min(MAX_DPR, window.devicePixelRatio || 1);
      width = window.innerWidth;
      height = window.innerHeight;
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      const target = flakeCount(width, density);
      if (flakes.length > target) {
        flakes.length = target;
      } else {
        while (flakes.length < target) flakes.push(spawn(width, height, true));
      }
    };

    const frame = (t: number) => {
      raf = window.requestAnimationFrame(frame);
      // Clamp dt so a long pause (tab hidden) doesn't teleport the flakes.
      const dt = last ? Math.min(0.05, (t - last) / 1000) : 0;
      last = t;
      ctx.clearRect(0, 0, width, height);
      for (const f of flakes) {
        f.y += f.vy * dt;
        f.phase += dt * 0.9;
        const x = f.x + Math.sin(f.phase) * f.drift;
        if (f.y - f.r > height) {
          Object.assign(f, spawn(width, height, false));
          continue;
        }
        ctx.beginPath();
        ctx.fillStyle = `rgba(${color}, ${f.alpha * opacity})`;
        ctx.arc(x, f.y, f.r, 0, Math.PI * 2);
        ctx.fill();
      }
    };

    const start = () => {
      if (raf) return;
      last = 0;
      raf = window.requestAnimationFrame(frame);
    };
    const stop = () => {
      if (!raf) return;
      window.cancelAnimationFrame(raf);
      raf = 0;
    };
    const onVisibility = () => (document.hidden ? stop() : start());

    flakes = [];
    resize();
    start();
    window.addEventListener("resize", resize);
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      window.removeEventListener("resize", resize);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [theme, density, opacity]);

  return <canvas ref={canvasRef} className="festiveSnow" aria-hidden="true" />;
}

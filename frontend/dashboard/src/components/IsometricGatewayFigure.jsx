import { useEffect, useMemo, useRef, useState } from "react";
import gsap from "gsap";
import {
  cylinder,
  depthOf,
  faceTextSvg,
  fitProjection,
  iso,
  lineSvg,
  planOutline,
  slabOf,
  solidSvg,
  topMatrix,
  translateAlong,
  wireSvg,
} from "./iso/iso-kit.mjs";
import "./iso/iso.css";

const VIEW_W = 860;
const VIEW_H = 420;

const LAYERS = [
  { label: "RATE · INPUT · OWASP", z: 16 },
  { label: "NORM · INJECT · SEMANTIC", z: 32 },
  { label: "CTX · DLP · MEMORY", z: 48 },
  { label: "AUTHZ · POLICY · DECIDE", z: 64 },
];

function buildAgentShieldScene() {
  const envelope = [
    [0, 0, 0],
    [380, 0, 0],
    [0, 200, 0],
    [380, 200, 0],
    [0, 0, 96],
    [380, 0, 96],
    [0, 200, 96],
    [380, 200, 96],
  ];
  const P = fitProjection(envelope, VIEW_W, VIEW_H, { pad: 34, azimuth: 42 });

  const parts = [];
  const addSolid = (paths, center, opts = {}, zBias = 0) => {
    parts.push({
      key: depthOf(center, P) + zBias,
      svg: solidSvg(paths, opts),
    });
  };

  // Floor base tray
  addSolid(slabOf({ x: 0, y: 10, w: 376, d: 180, r: 8 }, 0, 8, P, 8, 1), [188, 100, 4], {
    tone: "lo",
    halo: true,
  }, -30);

  // 1. AI AGENT module (left)
  addSolid(slabOf({ x: 20, y: 65, w: 72, d: 70, r: 5 }, 8, 18, P, 6, 0.8), [56, 100, 17], {
    tone: "mid",
  });
  const agentLabel = faceTextSvg(topMatrix([28, 86], 26.2, P, "x"), "AI AGENT", {
    size: 5.5,
    tone: "hi",
  });
  const agentSub = faceTextSvg(topMatrix([28, 96], 26.2, P, "x"), "email-agent-01", {
    size: 4.2,
    tone: "mid",
  });

  // 2. AGENTSHIELD GATEWAY 4-tier security stack (center)
  addSolid(slabOf({ x: 132, y: 40, w: 112, d: 120, r: 6 }, 8, 8, P, 6, 0.6), [188, 100, 12], {
    tone: "lo",
  });

  const layerTexts = LAYERS.map((layer) => {
    addSolid(
      slabOf({ x: 140, y: 48, w: 96, d: 104, r: 4 }, layer.z, 11, P, 6, 0.6),
      [188, 100, layer.z + 5.5],
      { tone: "hi" }
    );
    return faceTextSvg(topMatrix([147, 134], layer.z + 11.2, P, "x"), layer.label, {
      size: 4.1,
      tone: "hi",
    });
  });

  // 3. PROTECTED TOOLS module (top-right)
  addSolid(slabOf({ x: 286, y: 30, w: 74, d: 62, r: 5 }, 8, 18, P, 6, 0.8), [323, 61, 17], {
    tone: "mid",
  });
  const toolsLabel = faceTextSvg(topMatrix([294, 48], 26.2, P, "x"), "TOOLS", {
    size: 5.5,
    tone: "hi",
  });
  const toolsSub = faceTextSvg(topMatrix([294, 58], 26.2, P, "x"), "read / send", {
    size: 4.2,
    tone: "mid",
  });

  // 4. SQLITE AUDIT LOG drum (bottom-right)
  addSolid(cylinder(323, 146, 28, 8, 22, P, 24, 0.8), [323, 146, 19], { tone: "mid" });
  const auditLabel = faceTextSvg(topMatrix([303, 145], 30.2, P, "x"), "AUDIT DB", {
    size: 4.8,
    tone: "hi",
  });

  // Signal conduits connecting Agent -> Gateway -> Tools & Gateway -> Audit DB
  const wires = [
    wireSvg(iso([92, 100, 17], P), iso([132, 100, 17], P), { tone: "hi", size: 1.5 }),
    wireSvg(iso([244, 80, 17], P), iso([286, 61, 17], P), {
      via: [iso([266, 80, 17], P), iso([266, 61, 17], P)],
      tone: "hi",
      size: 1.5,
    }),
    wireSvg(iso([244, 125, 17], P), iso([295, 146, 17], P), {
      via: [iso([268, 125, 17], P), iso([268, 146, 17], P)],
      tone: "mid",
      size: 1.5,
    }),
  ].join("");

  // Subtle floor grid accent around gateway
  const gatewayOutline = lineSvg(
    planOutline({ x: 126, y: 34, w: 124, d: 132, r: 8 }, 8.2, P),
    { tone: "faint" }
  );

  parts.sort((a, b) => a.key - b.key);

  // Moving request packet + security gate barrier
  const packetSvg = solidSvg(
    slabOf({ x: 94, y: 92, w: 16, d: 16, r: 3 }, 20, 10, P, 4, 0.5),
    { tone: "lit", lit: true }
  );
  const barrierSvg = solidSvg(
    slabOf({ x: 256, y: 50, w: 6, d: 40, r: 1 }, 8, 28, P, 4, 0.4),
    { tone: "lit", lit: true }
  );

  return {
    P,
    staticHtml:
      parts.map((p) => p.svg).join("") +
      gatewayOutline +
      wires +
      agentLabel +
      agentSub +
      layerTexts.join("") +
      toolsLabel +
      toolsSub +
      auditLabel,
    packetSvg,
    barrierSvg,
  };
}

export default function IsometricGatewayFigure({
  decision = "ALLOW",
  toolName = "read_file",
  latencyMs = 1.2,
}) {
  const scene = useMemo(() => buildAgentShieldScene(), []);
  const [selectedState, setSelectedState] = useState(null);
  const activeDecision = selectedState || decision || "ALLOW";

  const [progress, setProgress] = useState(1);
  const tweenState = useRef({ value: 1 });

  useEffect(() => {
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      setProgress(1);
      return undefined;
    }
    tweenState.current.value = 0;
    const tween = gsap.to(tweenState.current, {
      value: 1,
      duration: 0.65,
      ease: "power3.out",
      onUpdate: () => setProgress(tweenState.current.value),
    });
    return () => tween.kill();
  }, [activeDecision]);

  const { P } = scene;
  const isBlock = activeDecision === "BLOCK";
  const isReview = activeDecision === "REVIEW";

  // Request packet travels from Agent -> Gateway -> Tools on ALLOW, stops before barrier on BLOCK, holds on REVIEW
  const packetDx = (isBlock ? 142 : isReview ? 112 : 210) * progress;
  const packetDy = (isBlock ? -18 : isReview ? -10 : -38) * progress;
  const packetTransform = translateAlong(P, [packetDx, packetDy, 0]);

  // Enforcement barrier rises on BLOCK, half-rises on REVIEW, drops flush on ALLOW
  const barrierDz = (isBlock ? 0 : isReview ? -14 : -26) * progress + (isBlock ? 0 : 0);
  const barrierTransform = translateAlong(P, [0, 0, isBlock ? 0 : barrierDz]);

  const accentHex = isBlock ? "#E11D48" : isReview ? "#D97706" : "#059669";

  return (
    <div
      data-theme="light"
      className="iso overflow-hidden rounded-xl border border-[#E2E8F0] bg-white text-[#18181B]"
      style={{ "--anatomy-lit": accentHex }}
    >
      <div className="flex items-center justify-between border-b border-slate-900/10 px-4 py-2 font-mono text-[11px] text-[#71717A]">
        <span>AGENTSHIELD · 3D ISOMETRIC ARCHITECTURE</span>
        <span style={{ color: accentHex }}>
          {activeDecision} · {toolName}
        </span>
      </div>

      <svg
        viewBox={`0 0 ${VIEW_W} ${VIEW_H}`}
        className="iso-svg h-[370px] w-full select-none"
        role="img"
        aria-label="Isometric AgentShield security gateway architecture"
      >
        <g dangerouslySetInnerHTML={{ __html: scene.staticHtml }} />
        <g transform={barrierTransform} dangerouslySetInnerHTML={{ __html: scene.barrierSvg }} />
        <g transform={packetTransform} dangerouslySetInnerHTML={{ __html: scene.packetSvg }} />
      </svg>

      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-slate-900/10 px-4 py-2 font-mono text-[11px] text-[#71717A]">
        <div className="flex items-center gap-1.5">
          <span>Simulate decision:</span>
          {["ALLOW", "REVIEW", "BLOCK"].map((pose) => (
            <button
              key={pose}
              type="button"
              onClick={() => setSelectedState(pose === selectedState ? null : pose)}
              className={`rounded border px-2 py-0.5 transition-colors duration-150 ${
                activeDecision === pose
                  ? "border-[#2563EB]/45 bg-[#2563EB]/10 text-[#18181B]"
                  : "border-slate-900/12 bg-slate-900/[0.03] text-[#71717A] hover:text-[#18181B]"
              }`}
            >
              {pose}
            </button>
          ))}
        </div>
        <span className="tabular-nums">
          {isBlock
            ? "STOPPED AT GATEWAY · 0 EXECUTIONS"
            : isReview
            ? "PENDING APPROVAL TOKEN"
            : "FORWARDED TO TOOLS · AUDIT LOGGED"}{" "}
          · {latencyMs} ms
        </span>
      </div>
    </div>
  );
}

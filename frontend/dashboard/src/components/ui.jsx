import { useEffect, useRef, useState } from "react";
import gsap from "gsap";

export function BrandShield({ size = 18 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2.5L4.5 5.6V11.8C4.5 16.7 7.7 21.1 12 22.5C16.3 21.1 19.5 16.7 19.5 11.8V5.6L12 2.5Z"
        stroke="#0F172A"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="M12 6.5L8 8.2V11.8C8 14.7 9.7 17.3 12 18.4C14.3 17.3 16 14.7 16 11.8V8.2L12 6.5Z"
        stroke="#059669"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
    </svg>
  );
}

export function GlassButton({
  type = "button",
  size = "md",
  material = "clear",
  className = "",
  disabled = false,
  onClick,
  children,
}) {
  const sizeCls = size === "sm" ? "h-8 px-3 text-xs" : "h-10 px-4 text-sm";
  const baseCls =
    material === "tinted"
      ? "shadow-sm hover:opacity-95"
      : "border border-[#E2E8F0] bg-white text-[#0F172A] shadow-sm hover:bg-[#F8FAFC] hover:border-[#CBD5E1]";
  return (
    <button
      type={type}
      disabled={disabled}
      onClick={onClick}
      className={`inline-flex items-center justify-center rounded-xl font-semibold transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2563EB] disabled:opacity-50 ${sizeCls} ${baseCls} ${className}`}
    >
      {children}
    </button>
  );
}

export function GlassTabs({ options = [], value, onValueChange, size = "sm", ...aria }) {
  const padCls = size === "sm" ? "px-3 py-1.5 text-xs" : "px-3.5 py-2 text-sm";
  return (
    <div
      role="tablist"
      {...aria}
      className="inline-flex items-center gap-1 rounded-full border border-[#E2E8F0] bg-[#F1F5F9] p-1"
    >
      {options.map((opt) => {
        const active = opt.value === value;
        return (
          <button
            key={opt.value}
            type="button"
            role="tab"
            aria-selected={active}
            onClick={() => onValueChange?.(opt.value)}
            className={`rounded-full font-semibold transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#2563EB] ${padCls} ${
              active
                ? "bg-[#0F172A] text-white shadow-sm"
                : "text-[#475569] hover:bg-white/80 hover:text-[#0F172A]"
            }`}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}

export function deriveAggregateDecision(data, isOff = false) {
  if (!data) return "ALLOW";
  const steps = data.steps || [];
  if (steps.some((s) => s.decision === "BLOCK")) return "BLOCK";
  if (isOff || steps.some((s) => s.decision === "REVIEW" || s.decision === "UNPROTECTED")) {
    return "REVIEW";
  }
  return "ALLOW";
}

export function DecisionBadge({ decision }) {
  const isBlock = decision === "BLOCK";
  const isReview = decision === "REVIEW";
  const pillStyle = isBlock
    ? "bg-[#FEE2E2] text-[#DC2626]"
    : isReview
    ? "bg-[#FEF3C7] text-[#B45309]"
    : "bg-[#ECFDF5] text-[#059669]";
  const dotColor = isBlock
    ? "bg-[#EF4444]"
    : isReview
    ? "bg-[#D97706]"
    : "bg-[#10B981]";
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ${pillStyle}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${dotColor}`} />
      {decision}
    </span>
  );
}

export function AnimatedNumber({ value }) {
  const [display, setDisplay] = useState(value);
  const numRef = useRef({ val: value });

  useEffect(() => {
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduced) {
      setDisplay(value);
      return undefined;
    }
    const tween = gsap.to(numRef.current, {
      val: value,
      duration: 0.55,
      ease: "power3.out",
      onUpdate: () => setDisplay(Math.round(numRef.current.val)),
    });
    return () => tween.kill();
  }, [value]);

  return <>{display}</>;
}

const SIGNAL_LABELS = {
  "taint:injection_detected": "Prompt injection detected",
  "taint:untrusted": "Untrusted external source",
  "owasp:LLM01": "OWASP LLM01:2026 · Prompt Injection",
  "owasp:LLM03": "OWASP LLM03:2026 · Excessive Agency",
  "owasp:ASI01": "OWASP ASI01:2025 · Agent Goal Hijack",
  "owasp:ASI02": "OWASP ASI02:2025 · Tool Misuse",
  "taint:confidential": "Confidential data accessed",
  "source:read_email.body": "Source: Email body (read_email)",
  "source:read_file": "Source: File content (read_file)",
  "pattern:instruction_override": "Instruction override attempt",
  "pattern:unauthorized_data_access": "Unauthorized data access",
  "pattern:data_exfiltration_instruction": "Data exfiltration instruction",
  "pattern:role_hijack": "Role or persona hijack",
};

export function formatSignalLabel(raw) {
  if (!raw) return "";
  if (SIGNAL_LABELS[raw]) return SIGNAL_LABELS[raw];
  const cleaned = String(raw)
    .replace(/^(taint|pattern|source|dlp|owasp|semantic|contextual):/i, (_m, prefix) => {
      const p = prefix.toLowerCase();
      if (p === "dlp") return "Sensitive data: ";
      if (p === "owasp") return "OWASP check: ";
      if (p === "source") return "Source: ";
      return "";
    })
    .replace(/[._]/g, " ")
    .trim();
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

export function formatPolicyLabel(raw) {
  if (!raw) return "";
  const s = String(raw);
  if (s === "tool:read_email") return "Allowed tool: Read email";
  if (s === "tool:read_file") return "Allowed tool: Read file";
  if (s === "tool:send_email") return "Tool policy: Send email";
  if (s.startsWith("rule_") && s.includes("send_email")) {
    return "Block rule: Untrusted / external email send";
  }
  if (s.startsWith("rule_")) {
    const clean = s.replace(/^rule_\d+:/, "").replace(/[:=_]/g, " ").trim();
    return `Policy rule: ${clean}`;
  }
  return s.replace(/[:_]/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

export function formatTaintLabel(raw) {
  const map = {
    injection_detected: "Injection detected",
    untrusted: "Untrusted source",
    confidential: "Confidential data",
    clean: "Clean",
  };
  return map[raw] || String(raw).replace(/_/g, " ");
}

export function MetricBar({ label, rawTitle, count, max, barClass = "bg-[#059669]" }) {
  const pct = max > 0 ? Math.round((count / max) * 100) : 0;
  return (
    <div className="space-y-1.5" title={rawTitle || label}>
      <div className="flex items-start justify-between gap-3 text-sm">
        <span className="font-medium leading-snug text-[#0F172A]">{label}</span>
        <span className="shrink-0 tabular-nums font-mono text-xs font-semibold text-[#64748B]">
          {count}
        </span>
      </div>
      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-200/80">
        <div
          className={`h-full rounded-full transition-[width] duration-300 ${barClass}`}
          style={{ width: `${pct}%` }}
        />
      </div>
    </div>
  );
}

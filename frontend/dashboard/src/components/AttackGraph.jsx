import { useMemo } from "react";
import {
  Background,
  BaseEdge,
  Controls,
  EdgeLabelRenderer,
  getBezierPath,
  MarkerType,
  Position,
  ReactFlow,
} from "@xyflow/react";

const KIND_X = {
  source: 30,
  asset: 30,
  taint: 310,
  agent: 590,
  gateway: 870,
  tool_call: 1170,
  destination: 1470,
};

const KIND_LABELS = {
  source: "Source",
  asset: "Asset",
  taint: "Taint",
  agent: "Agent",
  gateway: "Gateway",
  tool_call: "Tool call",
  destination: "Destination",
};

function GatewayShieldMark() {
  return (
    <svg
      width="20"
      height="20"
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      className="mt-0.5 shrink-0"
    >
      <path
        d="M12 2.5L4.5 5.6V11.8C4.5 16.7 7.7 21.1 12 22.5C16.3 21.1 19.5 16.7 19.5 11.8V5.6L12 2.5Z"
        fill="#059669"
        fillOpacity="0.10"
        stroke="#18181B"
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

function NetworkEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  label,
  data,
  markerEnd,
}) {
  const [edgePath, labelX, labelY] = getBezierPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
  });

  const status = data?.status || "INFO";
  const isBlocked = status === "BLOCK";
  const isActive = status === "ALLOW" || status === "ACTIVE";
  const isTainted = status === "TAINTED" || status === "REVIEW";

  const stroke = isBlocked
    ? "#E11D48"
    : isActive
    ? "#94A3B8"
    : isTainted
    ? "#D97706"
    : "#CBD5E1";

  // Keep edge badges concise so the graph stays readable.
  const shortLabel = isBlocked ? "BLOCKED" : label && !label.startsWith("taints=") ? label : "";

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        style={{
          stroke,
          strokeWidth: isBlocked ? 1.6 : 1.25,
          strokeDasharray: isBlocked ? "5 5" : undefined,
        }}
      />

      {isActive && (
        <circle r="2.8" fill="#059669">
          <animateMotion dur="3.8s" repeatCount="indefinite" path={edgePath} />
        </circle>
      )}

      {isTainted && (
        <circle r="2.3" fill="#D97706">
          <animateMotion dur="4.4s" repeatCount="indefinite" path={edgePath} />
        </circle>
      )}

      {(isBlocked || shortLabel) && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: "none",
            }}
            className="flex items-center gap-1"
          >
            {isBlocked && (
              <span className="flex h-4 w-4 items-center justify-center rounded-full border border-[#E11D48] bg-[#FEF2F2] text-[10px] font-semibold text-[#E11D48]">
                ×
              </span>
            )}
            {shortLabel && (
              <span
                className={`rounded border px-1.5 py-0.5 font-mono text-[10px] ${
                  isBlocked
                    ? "border-[#E11D48]/35 bg-[#FEF2F2] text-[#B91C1C]"
                    : "border-slate-900/12 bg-white/95 text-[#71717A]"
                }`}
              >
                {shortLabel}
              </span>
            )}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
}

const EDGE_TYPES = { network: NetworkEdge };

function nodeCardStyle(kind, status) {
  if (kind === "gateway") {
    return "border-[#2563EB]/45 bg-white/90 backdrop-blur-xl text-[#18181B] shadow-[0_8px_24px_rgba(13,148,136,0.12),inset_0_1px_0_rgba(255,255,255,0.9)]";
  }
  if (status === "BLOCK") {
    return "border-[#E11D48]/35 bg-[#FEF2F2]/90 backdrop-blur-xl text-[#991B1B] shadow-[0_8px_20px_rgba(220,38,38,0.08)]";
  }
  if (status === "REVIEW") {
    return "border-[#D97706]/35 bg-[#FFFBEB]/90 backdrop-blur-xl text-[#92400E] shadow-[0_8px_20px_rgba(217,119,6,0.08)]";
  }
  if (status === "TAINTED" || kind === "taint" || status === "CONFIDENTIAL") {
    return "border-[#D97706]/35 bg-[#FFF7ED]/90 backdrop-blur-xl text-[#9A3412] shadow-[0_8px_20px_rgba(217,119,6,0.08)]";
  }
  if (status === "ALLOW" || status === "PUBLIC") {
    return "border-slate-900/12 bg-white/90 backdrop-blur-xl text-[#18181B] shadow-[0_8px_20px_rgba(15,23,42,0.06)]";
  }
  return "border-slate-900/10 bg-white/85 backdrop-blur-xl text-[#18181B] shadow-[0_8px_20px_rgba(15,23,42,0.05)]";
}

function statusDotClass(kind, status) {
  if (kind === "gateway") return "bg-[#059669]";
  if (status === "BLOCK") return "bg-[#E11D48]";
  if (status === "REVIEW" || status === "TAINTED" || status === "CONFIDENTIAL") return "bg-[#D97706]";
  if (status === "ALLOW" || status === "PUBLIC") return "bg-[#059669]";
  return "bg-[#71717A]";
}

function NodeCard({ node }) {
  return (
    <div
      className={`min-w-[205px] max-w-[240px] rounded-xl border px-3.5 py-2.5 transition-colors duration-150 ${nodeCardStyle(
        node.kind,
        node.status
      )}`}
    >
      <div className="flex items-start gap-2.5 text-left">
        {node.kind === "gateway" ? (
          <GatewayShieldMark />
        ) : (
          <span
            className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${statusDotClass(
              node.kind,
              node.status
            )}`}
          />
        )}
        <div className="min-w-0">
          <div className="font-mono text-[11px] text-[#71717A]">
            {KIND_LABELS[node.kind] || node.kind} · {node.status}
          </div>
          <div className="mt-0.5 whitespace-pre-line break-words text-[13px] font-medium leading-snug text-[#18181B]">
            {node.label}
          </div>
        </div>
      </div>
    </div>
  );
}

export default function AttackGraph({ graph, onSelectNode, heightClass = "h-[440px]" }) {
  const { nodes, edges } = useMemo(() => {
    const rawNodes = graph?.nodes || [];
    const rawEdges = graph?.edges || [];

    if (!rawNodes.length) {
      const baseNodes = [
        {
          id: "topo:agent",
          kind: "agent",
          label: "AI Agent\nemail-agent-01",
          status: "Ready",
          metadata: { role: "Caller", boundary: "Untrusted until inspected" },
        },
        {
          id: "topo:gateway",
          kind: "gateway",
          label: "AgentShield Gateway\n14 security layers",
          status: "Active",
          metadata: {
            layers: [
              "Rate Limiter",
              "Input Analyzer",
              "OWASP Checks",
              "Content Normalizer",
              "Injection + Semantic + Contextual",
              "DLP + Memory Guard",
              "Authorization + Policy + Decision",
            ],
          },
        },
        {
          id: "topo:tools",
          kind: "tool_call",
          label: "Protected Tools\nread_email, read_file, send_email",
          status: "ALLOW",
          metadata: { enforcement: "Only gateway.py executes tools" },
        },
      ];
      const flowNodes = baseNodes.map((n, i) => ({
        id: n.id,
        position: { x: 80 + i * 330, y: 150 },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: { label: <NodeCard node={n} />, raw: n },
      }));
      const flowEdges = [
        {
          id: "topo:e1",
          type: "network",
          source: "topo:agent",
          target: "topo:gateway",
          label: "inspects",
          data: { status: "ACTIVE" },
          markerEnd: { type: MarkerType.ArrowClosed, color: "#71717A" },
        },
        {
          id: "topo:e2",
          type: "network",
          source: "topo:gateway",
          target: "topo:tools",
          label: "allow only",
          data: { status: "ALLOW" },
          markerEnd: { type: MarkerType.ArrowClosed, color: "#059669" },
        },
      ];
      return { nodes: flowNodes, edges: flowEdges };
    }

    // Keep the network clean by showing the most recent 8 tool_call nodes and their connected context.
    const toolCalls = rawNodes.filter((n) => n.kind === "tool_call").slice(-8);
    const visibleToolIds = new Set(toolCalls.map((n) => n.id));
    const connectedIds = new Set(["gateway:core", ...visibleToolIds]);

    for (const e of rawEdges) {
      if (visibleToolIds.has(e.source) || visibleToolIds.has(e.target)) {
        connectedIds.add(e.source);
        connectedIds.add(e.target);
      }
    }

    const filteredNodes = rawNodes.filter((n) => connectedIds.has(n.id));
    const laneCounts = {};
    const gatewayNode = {
      id: "gateway:core",
      kind: "gateway",
      label: "AgentShield Gateway\n14-layer boundary",
      status: "Active",
      metadata: {
        role: "Runtime Security Enforcement Boundary",
        shown_events: toolCalls.length,
      },
    };

    const allNodes = [...filteredNodes, gatewayNode];
    const flowNodes = allNodes.map((n) => {
      const lane = n.kind in KIND_X ? n.kind : "tool_call";
      const idx = laneCounts[lane] || 0;
      laneCounts[lane] = idx + 1;

      const yOffset = n.kind === "gateway" ? 160 : 30 + idx * 112;
      return {
        id: n.id,
        position: { x: KIND_X[lane], y: yOffset },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
        data: { label: <NodeCard node={n} />, raw: n },
      };
    });

    const agentIds = new Set(filteredNodes.filter((n) => n.kind === "agent").map((n) => n.id));
    const flowEdges = [];
    const seenGatewayFromAgent = new Set();

    for (const e of rawEdges) {
      if (!connectedIds.has(e.source) || !connectedIds.has(e.target)) continue;

      if (agentIds.has(e.source) && e.target.startsWith("req:")) {
        if (!seenGatewayFromAgent.has(e.source)) {
          seenGatewayFromAgent.add(e.source);
          flowEdges.push({
            id: `gw:in:${e.source}`,
            type: "network",
            source: e.source,
            target: "gateway:core",
            label: "inspects",
            data: { status: "ACTIVE" },
            markerEnd: { type: MarkerType.ArrowClosed, color: "#71717A" },
          });
        }
        flowEdges.push({
          id: `gw:out:${e.id}`,
          type: "network",
          source: "gateway:core",
          target: e.target,
          label: e.label,
          data: { status: e.status },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: e.status === "BLOCK" ? "#E11D48" : "#71717A",
          },
        });
      } else {
        flowEdges.push({
          id: e.id,
          type: "network",
          source: e.source,
          target: e.target,
          label: e.label,
          data: { status: e.status },
          markerEnd: {
            type: MarkerType.ArrowClosed,
            color: e.status === "BLOCK" ? "#E11D48" : "#71717A",
          },
        });
      }
    }

    return { nodes: flowNodes, edges: flowEdges };
  }, [graph]);

  return (
    <div className="overflow-hidden rounded-xl border border-[#E2E8F0] bg-white">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2 text-[11px] font-medium text-[#64748B]">
        <div className="flex flex-wrap items-center gap-1.5">
          <span>1. Source / Asset</span>
          <span className="text-[#CBD5E1]">→</span>
          <span>2. Sticky Taint</span>
          <span className="text-[#CBD5E1]">→</span>
          <span>3. Agent</span>
          <span className="text-[#CBD5E1]">→</span>
          <span className="font-semibold text-[#0F172A]">4. AgentShield Gateway</span>
          <span className="text-[#CBD5E1]">→</span>
          <span>5. Tool Decision</span>
          <span className="text-[#CBD5E1]">→</span>
          <span>6. Destination</span>
        </div>
        <div className="flex items-center gap-3">
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-[#059669]" /> Allow
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-[#D97706]" /> Taint
          </span>
          <span className="inline-flex items-center gap-1">
            <span className="h-2 w-2 rounded-full bg-[#DC2626]" /> Block
          </span>
        </div>
      </div>
      <div className={heightClass}>
        <ReactFlow
          nodes={nodes}
          edges={edges}
          edgeTypes={EDGE_TYPES}
          onNodeClick={(_evt, node) => onSelectNode?.(node.data.raw)}
          fitView
          fitViewOptions={{ padding: 0.18 }}
        >
          <Background color="#CBD5E1" gap={26} size={1} />
          <Controls />
        </ReactFlow>
      </div>
    </div>
  );
}

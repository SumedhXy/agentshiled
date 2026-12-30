"""AgentShield Security Gateway.

This is the ONLY module allowed to execute tools from backend/tools.py.
Every tool call passes through the multi-layered security engine:
  1. Input Analyzer (validation, normalization, spoofed-label stripping)
  2. Prompt Injection Detector (direct & obfuscated patterns)
  3. DLP Engine (asset classification, outbound references, secret patterns)
  4. Policy Engine (deterministic YAML rules + monotonic session taints)
  5. Decision Engine (BLOCK > REVIEW > ALLOW precedence + risk level)

After ALLOW execution, tool output is scanned for indirect prompt injection
and backend taints are applied monotonically. Unknown tools, missing policies,
and errors all fail closed (BLOCK).
"""

from __future__ import annotations

from collections.abc import Mapping, Set
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
import time
from typing import Any
from uuid import uuid4

from backend.approvals import ApprovalManager, ApprovalRecord
from backend.audit import AuditLogger
from backend.security.authorization import check_authorization
from backend.security.contextual_detector import detect_contextual_risk
from backend.security.decision_engine import RiskLevel, decide
from backend.security.detection_aggregator import deduplicate_findings, inspect_content
from backend.security.dlp import inspect_dlp
from backend.security.input_analyzer import SecurityFinding, analyze_request
from backend.security.labels import TaintTracker
from backend.security.memory_guard import MEMORY_READ_TOOLS, inspect_memory_read, inspect_memory_write
from backend.security.owasp_checks import inspect_owasp
from backend.security.policy import DecisionAction, Policy, PolicyDecision, PolicyError, evaluate_policy, load_policy
from backend.security.rate_limiter import SlidingWindowRateLimiter
from backend.tools import MockToolbox

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent.parent / "config" / "policies.yaml"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class GatewayResponse:
    """Structured response returned by the gateway for every tool call."""

    request_id: str
    decision: DecisionAction
    executed: bool
    reason: str
    matched_policies: tuple[str, ...] = field(default_factory=tuple)
    evidence: tuple[str, ...] = field(default_factory=tuple)
    result: Any = None
    error: str | None = None
    decision_id: str = ""
    risk_level: RiskLevel = "LOW"
    findings: tuple[SecurityFinding, ...] = field(default_factory=tuple)
    evaluation_ms: float = 0.0


class SecurityGateway:
    """Runtime enforcement boundary between an agent and mock tools."""

    def __init__(
        self,
        *,
        policy_path: str | Path = DEFAULT_POLICY_PATH,
        policy: Policy | None = None,
        toolbox: MockToolbox | None = None,
        audit_logger: AuditLogger | None = None,
        taint_tracker: TaintTracker | None = None,
        agent_permissions: Mapping[str, Set[str]] | None = None,
        approval_manager: ApprovalManager | None = None,
        rate_limiter: SlidingWindowRateLimiter | None = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.toolbox = toolbox or MockToolbox()
        self.audit_logger = audit_logger or AuditLogger(":memory:")
        self.taint_tracker = taint_tracker or TaintTracker()
        self.agent_permissions = agent_permissions
        self.approval_manager = approval_manager or ApprovalManager()
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()

        self._policy_load_error: str | None = None
        if policy is not None:
            self.policy: Policy | None = policy
        else:
            try:
                self.policy = load_policy(self.policy_path)
            except PolicyError as exc:
                # Fail closed: keep policy as None so every call is BLOCKED.
                self.policy = None
                self._policy_load_error = str(exc)

    def approve_request(self, request_id: str, *, reviewed_by: str) -> str:
        """Human-approval helper: approve a pending REVIEW request and return a single-use token."""
        return self.approval_manager.approve(request_id, reviewed_by=reviewed_by)

    def reject_request(self, request_id: str, *, reviewed_by: str) -> ApprovalRecord:
        """Human-approval helper: reject a pending REVIEW request."""
        return self.approval_manager.reject(request_id, reviewed_by=reviewed_by)

    def call_tool(
        self,
        *,
        session_id: str,
        agent_id: str,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
        intended_task: str | None = None,
        approval_token: str | None = None,
    ) -> GatewayResponse:
        """Intercept, evaluate across all security layers, log, and enforce."""
        request_id = f"REQ-{uuid4().hex[:12]}"
        safe_args = dict(arguments) if isinstance(arguments, Mapping) else {}
        taints_before = self.taint_tracker.get_taints(session_id)
        t_start = time.perf_counter()

        def _elapsed_ms() -> float:
            return round((time.perf_counter() - t_start) * 1000.0, 3)

        try:
            if self.policy is None:
                reason = (
                    f"Policy unavailable; failing closed: {self._policy_load_error}"
                    if self._policy_load_error
                    else "Policy unavailable; failing closed."
                )
                decision = decide(
                    PolicyDecision(
                        decision="BLOCK",
                        reason=reason,
                        matched_policies=("missing_policy",),
                        evidence=("policy_unavailable",),
                    )
                )
                self.audit_logger.log_decision(
                    request_id=request_id,
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=str(tool_name),
                    arguments=safe_args,
                    decision=decision.decision,
                    reason=decision.reason,
                    matched_policies=decision.matched_policies,
                    evidence=decision.evidence,
                    taints_before=sorted(taints_before),
                    taints_after=sorted(taints_before),
                )
                return GatewayResponse(
                    request_id=request_id,
                    decision=decision.decision,
                    executed=False,
                    reason=decision.reason,
                    matched_policies=decision.matched_policies,
                    evidence=decision.evidence,
                    decision_id=decision.decision_id,
                    risk_level=decision.risk_level,
                    findings=decision.findings,
                )

            # Layer 0: Sliding-window rate limiting (fail closed before heavy work).
            rate_findings = self.rate_limiter.check(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=str(tool_name),
            )
            if rate_findings:
                rate_decision = decide(
                    PolicyDecision(
                        decision="BLOCK",
                        reason=rate_findings[0].message,
                        matched_policies=("rate_limit",),
                        evidence=rate_findings[0].evidence,
                    ),
                    rate_findings,
                )
                eval_ms = _elapsed_ms()
                self.audit_logger.log_decision(
                    request_id=request_id,
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=str(tool_name),
                    arguments=safe_args,
                    decision="BLOCK",
                    reason=rate_decision.reason,
                    matched_policies=rate_decision.matched_policies,
                    evidence=rate_decision.evidence,
                    taints_before=sorted(taints_before),
                    taints_after=sorted(taints_before),
                    evaluation_ms=eval_ms,
                )
                return GatewayResponse(
                    request_id=request_id,
                    decision="BLOCK",
                    executed=False,
                    reason=rate_decision.reason,
                    matched_policies=rate_decision.matched_policies,
                    evidence=rate_decision.evidence,
                    decision_id=rate_decision.decision_id,
                    risk_level=rate_decision.risk_level,
                    findings=rate_decision.findings,
                    evaluation_ms=eval_ms,
                )

            # Layer 1: Input Analyzer (validation, normalization, label stripping).
            normalized = analyze_request(
                session_id=session_id,
                agent_id=agent_id,
                tool_name=tool_name,
                arguments=arguments,
            )
            findings: list[SecurityFinding] = list(normalized.findings)

            # Layer 1b: OWASP boundary checks (SQLi, CMDi, XSS, SSRF, CRLF, LLM10).
            findings.extend(inspect_owasp(normalized))

            # Layer 2: Multi-Engine Detection (normalization + rules + obfuscation + semantic).
            for field_name, field_value in normalized.text_fields.items():
                report = inspect_content(
                    field_value, source=f"{normalized.tool_name}.args.{field_name}"
                )
                findings.extend(report.findings)

            # Layer 3: Contextual Detector (taints, destination, optional intended task).
            findings.extend(
                detect_contextual_risk(
                    normalized,
                    session_taints=taints_before,
                    file_classifications=self.policy.files,
                    trusted_recipients=self.policy.trusted_recipients,
                    intended_task=intended_task,
                )
            )

            # Layer 4: DLP Engine (outbound asset & secret inspection).
            findings.extend(
                inspect_dlp(
                    normalized,
                    file_classifications=self.policy.files,
                    trusted_recipients=self.policy.trusted_recipients,
                )
            )

            # Layer 4b: Memory Poisoning Guard (for memory write tools).
            findings.extend(
                inspect_memory_write(
                    tool_name=normalized.tool_name,
                    arguments=normalized.arguments,
                    session_taints=taints_before,
                )
            )

            # Layer 5: Authorization Engine (independent per-agent, per-tool permissions).
            findings.extend(
                check_authorization(
                    agent_id=agent_id,
                    tool_name=normalized.tool_name,
                    agent_permissions=self.agent_permissions,
                )
            )

            # Deduplicate overlapping findings across detectors.
            findings = list(deduplicate_findings(findings))

            # Layer 6: Policy Engine (deterministic rules + backend taints).
            policy_decision = evaluate_policy(
                policy=self.policy,
                tool_name=normalized.tool_name,
                arguments=normalized.arguments,
                session_taints=taints_before,
            )

            # Layer 7: Decision Engine (BLOCK > REVIEW > ALLOW).
            final_decision = decide(policy_decision, findings)

            # BLOCK can never be bypassed, even if an approval token is supplied.
            if final_decision.decision == "BLOCK":
                eval_ms = _elapsed_ms()
                self.audit_logger.log_decision(
                    request_id=request_id,
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=normalized.tool_name,
                    arguments=normalized.arguments,
                    decision="BLOCK",
                    reason=final_decision.reason,
                    matched_policies=final_decision.matched_policies,
                    evidence=final_decision.evidence,
                    taints_before=sorted(taints_before),
                    taints_after=sorted(taints_before),
                    evaluation_ms=eval_ms,
                )
                return GatewayResponse(
                    request_id=request_id,
                    decision="BLOCK",
                    executed=False,
                    reason=final_decision.reason,
                    matched_policies=final_decision.matched_policies,
                    evidence=final_decision.evidence,
                    decision_id=final_decision.decision_id,
                    risk_level=final_decision.risk_level,
                    findings=final_decision.findings,
                    evaluation_ms=eval_ms,
                )

            # REVIEW executes ONLY with a valid single-use approval token matching the exact call.
            approval_evidence: tuple[str, ...] = ()
            if final_decision.decision == "REVIEW":
                consumed = (
                    self.approval_manager.consume_token(
                        token=approval_token,
                        session_id=session_id,
                        agent_id=agent_id,
                        tool_name=normalized.tool_name,
                        arguments=normalized.arguments,
                    )
                    if approval_token
                    else None
                )
                if consumed is None:
                    self.approval_manager.create_pending(
                        request_id=request_id,
                        decision_id=final_decision.decision_id,
                        session_id=session_id,
                        agent_id=agent_id,
                        tool_name=normalized.tool_name,
                        arguments=normalized.arguments,
                    )
                    eval_ms = _elapsed_ms()
                    self.audit_logger.log_decision(
                        request_id=request_id,
                        session_id=session_id,
                        agent_id=agent_id,
                        tool_name=normalized.tool_name,
                        arguments=normalized.arguments,
                        decision="REVIEW",
                        reason=final_decision.reason,
                        matched_policies=final_decision.matched_policies,
                        evidence=final_decision.evidence,
                        taints_before=sorted(taints_before),
                        taints_after=sorted(taints_before),
                        evaluation_ms=eval_ms,
                    )
                    return GatewayResponse(
                        request_id=request_id,
                        decision="REVIEW",
                        executed=False,
                        reason=final_decision.reason,
                        matched_policies=final_decision.matched_policies,
                        evidence=final_decision.evidence,
                        decision_id=final_decision.decision_id,
                        risk_level=final_decision.risk_level,
                        findings=final_decision.findings,
                        evaluation_ms=eval_ms,
                    )
                approval_evidence = (
                    f"approval_consumed:{consumed.request_id}",
                    f"reviewed_by:{consumed.reviewed_by}",
                )

            # ALLOW: execute tool using normalized (label-stripped) arguments.
            started_at = _utc_now()
            try:
                tool_result = self.toolbox.execute(normalized.tool_name, normalized.arguments)
            except Exception as exec_exc:
                self.audit_logger.log_execution(
                    request_id=request_id,
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=normalized.tool_name,
                    status="ERROR",
                    started_at=started_at,
                )
                error_evidence = final_decision.evidence + (type(exec_exc).__name__,)
                self.audit_logger.log_decision(
                    request_id=request_id,
                    session_id=session_id,
                    agent_id=agent_id,
                    tool_name=normalized.tool_name,
                    arguments=normalized.arguments,
                    decision="BLOCK",
                    reason=f"Tool execution error: {exec_exc}",
                    matched_policies=final_decision.matched_policies,
                    evidence=error_evidence,
                    taints_before=sorted(taints_before),
                    taints_after=sorted(taints_before),
                )
                return GatewayResponse(
                    request_id=request_id,
                    decision="BLOCK",
                    executed=False,
                    reason=f"Tool execution error: {exec_exc}",
                    matched_policies=final_decision.matched_policies,
                    evidence=error_evidence,
                    error=str(exec_exc),
                    decision_id=final_decision.decision_id,
                    risk_level="HIGH",
                    findings=final_decision.findings,
                )

            # Update backend-assigned session taints monotonically.
            taints_after = self.taint_tracker.apply_tool_result(
                session_id=session_id,
                tool_name=normalized.tool_name,
                arguments=normalized.arguments,
                tool_config=self.policy.tools[normalized.tool_name],
                file_classifications=self.policy.files,
            )

            # Post-execution scan for indirect prompt injection via Detection Aggregator.
            output_findings: list[SecurityFinding] = []
            if normalized.tool_name in MEMORY_READ_TOOLS:
                output_findings.extend(
                    inspect_memory_read(tool_result, source=normalized.tool_name)
                )
            elif isinstance(tool_result, str):
                output_findings.extend(
                    inspect_content(tool_result, source=normalized.tool_name).findings
                )
            elif isinstance(tool_result, Mapping):
                for key, val in tool_result.items():
                    if isinstance(val, str):
                        output_findings.extend(
                            inspect_content(val, source=f"{normalized.tool_name}.{key}").findings
                        )
            suspicious_output = any(
                f.recommended_action in ("REVIEW", "BLOCK") for f in output_findings
            )
            all_findings = final_decision.findings + deduplicate_findings(output_findings)
            evidence = final_decision.evidence + approval_evidence
            risk_level = final_decision.risk_level
            if suspicious_output:
                taints_after = self.taint_tracker.add_taint(session_id, "injection_detected")
                evidence = tuple(
                    dict.fromkeys(
                        evidence
                        + ("taint:injection_detected",)
                        + tuple(ev for f in output_findings for ev in f.evidence)
                    )
                )
                risk_level = "HIGH"

            self.audit_logger.log_execution(
                request_id=request_id,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=normalized.tool_name,
                status="SUCCESS",
                started_at=started_at,
            )
            eval_ms = _elapsed_ms()
            self.audit_logger.log_decision(
                request_id=request_id,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=normalized.tool_name,
                arguments=normalized.arguments,
                decision="ALLOW",
                reason=final_decision.reason,
                matched_policies=final_decision.matched_policies,
                evidence=evidence,
                taints_before=sorted(taints_before),
                taints_after=sorted(taints_after),
                evaluation_ms=eval_ms,
            )
            return GatewayResponse(
                request_id=request_id,
                decision="ALLOW",
                executed=True,
                reason=final_decision.reason,
                matched_policies=final_decision.matched_policies,
                evidence=evidence,
                result=tool_result,
                decision_id=final_decision.decision_id,
                risk_level=risk_level,
                findings=all_findings,
                evaluation_ms=eval_ms,
            )
        except Exception as exc:  # Fail closed on any unexpected gateway error.
            reason = f"Gateway error; failing closed: {exc}"
            self.audit_logger.log_decision(
                request_id=request_id,
                session_id=session_id,
                agent_id=agent_id,
                tool_name=str(tool_name),
                arguments=safe_args,
                decision="BLOCK",
                reason=reason,
                matched_policies=("gateway_error",),
                evidence=(type(exc).__name__,),
                taints_before=sorted(taints_before),
                taints_after=sorted(taints_before),
            )
            return GatewayResponse(
                request_id=request_id,
                decision="BLOCK",
                executed=False,
                reason=reason,
                matched_policies=("gateway_error",),
                evidence=(type(exc).__name__,),
                error=str(exc),
                risk_level="HIGH",
            )

    def execute_unprotected_baseline(
        self,
        tool_name: str,
        arguments: Mapping[str, Any] | None = None,
    ) -> Any:
        """Execute a mock tool directly for unprotected baseline benchmarks only."""
        return self.toolbox.execute(tool_name, dict(arguments) if isinstance(arguments, Mapping) else {})

    def close(self) -> None:
        self.audit_logger.close()

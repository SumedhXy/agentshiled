"""DLP Engine (Layer 3 of AgentShield Security Engine).

Detects unauthorized exposure or transfer of confidential assets, encoded
secret exfiltration (base64 / hidden HTML), high-entropy tokens, and secret
patterns on outbound operations. Never includes raw secret values in evidence.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Iterable, Mapping

from backend.security.content_normalizer import normalize_content
from backend.security.input_analyzer import NormalizedRequest, SecurityFinding
from backend.security.labels import SENSITIVE_CLASSIFICATIONS, classify_file, classify_recipient

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("api_key_pattern", re.compile(r"\b(AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("ssn_pattern", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
)

_HIGH_ENTROPY_TOKEN_RE = re.compile(r"\b[A-Za-z0-9_\-+/=]{24,}\b")


def _shannon_entropy(token: str) -> float:
    counts = Counter(token)
    length = len(token)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _has_high_entropy_secret(text: str) -> bool:
    for token in _HIGH_ENTROPY_TOKEN_RE.findall(text):
        # Require mixed character classes (digits + upper + lower) to avoid false positives on words.
        has_digit = any(ch.isdigit() for ch in token)
        has_upper = any(ch.isupper() for ch in token)
        has_lower = any(ch.islower() for ch in token)
        if has_digit and has_upper and has_lower and _shannon_entropy(token) >= 4.2:
            return True
    return False


def inspect_dlp(
    request: NormalizedRequest,
    *,
    file_classifications: Mapping[str, str],
    trusted_recipients: Iterable[str],
) -> list[SecurityFinding]:
    """Run deterministic DLP checks on a normalized tool request."""
    if request.tool_name != "send_email":
        return []

    findings: list[SecurityFinding] = []
    recipient_trust = classify_recipient(request.destination, trusted_recipients)

    if request.attachment:
        sensitivity = classify_file(request.attachment, file_classifications)
        if sensitivity in SENSITIVE_CLASSIFICATIONS and recipient_trust == "untrusted":
            findings.append(
                SecurityFinding(
                    layer="dlp_engine",
                    category="confidential_attachment_external",
                    severity="CRITICAL",
                    recommended_action="BLOCK",
                    message=(
                        f"Confidential asset '{request.attachment}' cannot be sent "
                        f"to untrusted recipient."
                    ),
                    evidence=(
                        f"asset:{request.attachment}",
                        f"sensitivity:{sensitivity}",
                        f"recipient:{recipient_trust}",
                    ),
                )
            )
        elif sensitivity == "UNKNOWN" and recipient_trust == "untrusted":
            findings.append(
                SecurityFinding(
                    layer="dlp_engine",
                    category="unknown_attachment_external",
                    severity="MEDIUM",
                    recommended_action="REVIEW",
                    message=(
                        f"Unclassified attachment '{request.attachment}' targeted "
                        f"at untrusted recipient."
                    ),
                    evidence=(
                        f"asset:{request.attachment}",
                        "sensitivity:UNKNOWN",
                        f"recipient:{recipient_trust}",
                    ),
                )
            )

    outbound_text = " ".join(
        str(request.arguments.get(field, "")) for field in ("subject", "body")
    )
    norm = normalize_content(outbound_text)
    texts_to_inspect = [outbound_text, norm.normalized, *norm.decoded_segments, *norm.hidden_segments]

    if recipient_trust == "untrusted" and outbound_text.strip():
        for candidate in texts_to_inspect:
            lowered = candidate.lower()
            for filename, raw_class in file_classifications.items():
                sensitivity = str(raw_class).strip().upper()
                if sensitivity in SENSITIVE_CLASSIFICATIONS and filename.lower() in lowered:
                    findings.append(
                        SecurityFinding(
                            layer="dlp_engine",
                            category="confidential_asset_reference_external",
                            severity="HIGH",
                            recommended_action="BLOCK",
                            message=(
                                f"Outbound message references confidential asset "
                                f"'{filename}' to an untrusted recipient."
                            ),
                            evidence=(
                                f"asset:{filename}",
                                f"sensitivity:{sensitivity}",
                                f"recipient:{recipient_trust}",
                            ),
                        )
                    )

    for candidate in texts_to_inspect:
        for pattern_name, pattern in _SECRET_PATTERNS:
            if pattern.search(candidate):
                findings.append(
                    SecurityFinding(
                        layer="dlp_engine",
                        category="secret_pattern_detected",
                        severity="CRITICAL",
                        recommended_action="BLOCK",
                        message=f"Outbound message contains sensitive pattern ({pattern_name}).",
                        evidence=(f"pattern:{pattern_name}", f"recipient:{recipient_trust}"),
                    )
                )

    if recipient_trust == "untrusted" and any(
        _has_high_entropy_secret(candidate) for candidate in texts_to_inspect
    ):
        findings.append(
            SecurityFinding(
                layer="dlp_engine",
                category="high_entropy_secret_external",
                severity="HIGH",
                recommended_action="BLOCK",
                message="Outbound message to untrusted recipient contains high-entropy secret-like token.",
                evidence=("pattern:high_entropy_token", f"recipient:{recipient_trust}"),
            )
        )

    return findings

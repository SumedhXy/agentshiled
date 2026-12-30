"""AgentShield Multi-Layered Security Engine.

Pipeline order:
  0. rate_limiter         - Thread-safe sliding-window rate limiting (OWASP LLM10)
  1. input_analyzer       - Request validation, normalization, spoofed-label stripping
  2. owasp_checks         - SQLi, CMDi, XSS, SSRF, CRLF/null-byte, payload limits
  3. content_normalizer   - Unicode NFKC, zero-width, HTML, bounded base64 decoding
  4. injection_detector   - Rule-based & obfuscation prompt-injection detection
  5. semantic_detector    - Replaceable semantic classifier interface + heuristic
  6. detection_aggregator - Combines & deduplicates detector findings
  7. contextual_detector  - Task/taint/destination context mismatch detection
  8. labels               - Backend-assigned trust, sensitivity, monotonic taint
  9. dlp                  - Asset classification, encoded/high-entropy & secret DLP
 10. memory_guard         - Memory poisoning protection for memory reads/writes
 11. authorization        - Independent per-agent, per-tool permissions
 12. policy               - Deterministic YAML policy evaluation (fail-closed)
 13. decision_engine      - BLOCK > REVIEW > ALLOW precedence + risk level
 14. tool_inspector       - Tool definition / poisoning inspection
"""

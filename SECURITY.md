# Truvell Security & Zero-Retention Architecture
**Contact:** `security@https://truvell.live/`

1. **Zero-Raw-PII Persistence:** Raw prompts, BOLs, driver IDs, SSNs, PHI, and PANs are evaluated strictly in volatile memory and immediately discarded. Only non-reversible SHA-256 digests, timestamps, rule IDs, and verdicts are written to the append-only Turso/libSQL hash chain (`GET /v1/audit/verify`), reconciling **EU AI Act Art. 12** logging with **GDPR Art. 17** erasure.
2. **Fail-Closed Peppered HMAC RBAC:** Credentials use versioned HMAC-SHA256 verification with strict role isolation (`client` for `/api/v1/guard`, `shadow` for `/v1/shadow/ingest`, `admin` for `/v1/audit/verify` and `/metrics`). Missing peppers or keys fail closed (`403` / startup abort).
3. **Deterministic Canonicalization:** Applies Unicode NFKC normalization, zero-width/BiDi stripping, homoglyph/leetspeak folding, and recursive Base64/Hex decoding prior to policy checks.
4. **Compliance Alignment:** Architecturally mapped to **EU AI Act (Art. 9, 12, 15, 50)**, **NIST AI RMF 1.0**, **ISO/IEC 42001**, **OWASP LLM Top 10**, **FMCSA**, **HIPAA**, and **PCI-DSS v4.0**. Formal third-party SOC 2 Type I attestation is scheduled on our funded compliance roadmap.

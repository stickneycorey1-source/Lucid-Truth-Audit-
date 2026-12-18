# Truvell v2.4.1 — production release record

**Status:** Deployed to production on 2026-12-18.  
**Production commit:** 715f20e80f73b9f5253cc1c63c9aa3e1b927fdb9

## Summary

v2.4.1 is the production baseline immediately preceding the v2.4.2 patch candidate. Its active runtime version is centralized in lta.app; the deployed /version endpoint reported commit prefix 715f20e and environment production.

## Release verification record

Read-only checks on both https://lucid-truth-audit.onrender.com and https://api.truvell.live reported:

- /readyz: ready=true.
- Database, audit ledger, HMAC audit, and rate-limiter checks: healthy.
- Shared rate limiting: enabled.
- Four policy packs loaded.
- /version: commit 715f20e, environment production.
- Render deployment for the exact commit: build succeeded and status live.

This is a point-in-time operational record. It is not a continuous availability guarantee, third-party security audit, or compliance certification.

## Scope limitations

The release record does not establish independent multi-region resilience, disaster-recovery acceptance, backup-restore success, a contractual SLA, or regulatory conformity. Those claims require separate evidence and approval.

## Next patch

See [v2.4.2 release notes](RELEASE_NOTES_v2.4.2.md) for the Unicode canonicalization hardening release candidate and its validation gates.

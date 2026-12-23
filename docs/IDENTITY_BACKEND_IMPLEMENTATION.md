# Truvell identity backend implementation status

**Branch:** `feat/truvell-identity-backend`  
**Status:** Initial backend primitives implemented; integration and production readiness pending.

## Implemented in this branch

- `lta/identity.py` verifies Supabase Auth user access tokens against the project's asymmetric JWKS endpoint.
- The verifier restricts algorithms to asymmetric signing algorithms, requires a key ID, validates issuer and audience, and requires token expiry, issue time, and subject claims.
- The verifier accepts only the Supabase `authenticated` Postgres role claim. It does not use user-editable metadata as authorization.
- Organization authorization is resolved through a repository contract using server-side membership data. The concrete REST adapter queries `organization_memberships` with the caller's access token and publishable project key, so Supabase RLS—not a service-role key—limits the lookup. Membership and organization status must both be active, and the returned user and organization IDs must match the requested principal and tenant.
- Owner/admin authorization requires `aal2` by default.
- Invitation helpers generate high-entropy tokens, store only SHA-256 digests, and compare digests in constant time.
- Unit tests cover token validation, issuer/audience/expiry/role rejection, algorithm rejection, MFA assurance, organization membership boundaries, and invitation token handling.

## Explicitly not implemented yet

This branch is a library-level foundation, not a production identity integration.

1. No FastAPI routes or dependencies are wired to this verifier yet.
2. A concrete RLS-scoped Supabase REST membership adapter is implemented. It sends the caller's bearer token and the publishable key, queries the caller's membership joined to the organization status, and does not use a service-role key. Live HTTP integration tests against Supabase remain pending.
3. Invitation creation, acceptance, expiry, revocation, and single-use consumption are not implemented as atomic database workflows.
4. Session revocation and user-ban checks are not implemented. Sensitive operations need an explicit live-session strategy; local JWT signature validation alone does not immediately invalidate an already-issued token.
5. Public account workflows, organization creation/owner assignment, and account lifecycle handling are not implemented.
6. No live HTTP integration test against Supabase has been run; only schema, policy, and privilege inspection has been completed.

## Live Supabase checks performed\n\n- Project reports `ACTIVE_HEALTHY`.\n- `profiles`, `organizations`, and `organization_memberships` exist with RLS enabled; `private.organization_invitations` exists with RLS enabled.\n- Authenticated users have SELECT grants on organizations and memberships, but no INSERT/UPDATE/DELETE grants on those tables. Anonymous users have no SELECT grant on these tables.\n- Membership SELECT policy scopes rows to `auth.uid() = user_id`; organization SELECT policy requires an active membership.\n- The invitation table has no client grants and no RLS policy; it is inaccessible to `anon` and `authenticated`, which is intentional for this server-only table. The security advisor reports this as an informational `rls_enabled_no_policy` finding; the absence of client grants is the reason it is not exposed.\n- No rows currently exist in the identity tables.\n\n## Security constraints for the next increment

- Never trust browser-supplied organization IDs, roles, plans, or admin flags without server-side authorization.
- Never use `raw_user_meta_data` for authorization.
- Do not expose Supabase service-role/secret credentials to client code.
- Do not add HS256 fallback using the Supabase JWT secret. If the project is still on legacy symmetric signing, stop and explicitly migrate/configure asymmetric signing or use the Auth server verification endpoint as documented by Supabase.
- Keep the JWKS cache short (at most ten minutes) and support signing-key rotation.
- Keep invitation acceptance transactional so expiry, revocation, and one-time use cannot race.
- Preserve LTA's existing pre-execution audit gate. This branch does not add a provider execution path.

## Validation required before merge

- Run the focused identity unit tests and the full existing pytest suite.
- Run dependency and secret scanning.
- Add concrete repository and route integration tests against a non-production Supabase test project.
- Prove cross-tenant denial, suspended membership denial, organization suspension denial, role escalation denial, MFA downgrade denial, invitation replay denial, and zero provider calls when LTA's required pre-execution audit write fails.
- Obtain independent security review on the exact PR head.

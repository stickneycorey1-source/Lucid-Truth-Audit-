# Truvell identity backend implementation status

**Branch:** `feat/truvell-identity-backend`  
**Status:** Initial backend primitives implemented; integration and production readiness pending.

## Implemented in this branch

- `lta/identity.py` verifies Supabase Auth user access tokens against the project's asymmetric JWKS endpoint.
- The verifier restricts algorithms to asymmetric signing algorithms, requires a key ID, validates issuer and audience, and requires token expiry, issue time, and subject claims.
- The verifier accepts only the Supabase `authenticated` Postgres role claim. It does not use user-editable metadata as authorization.
- The verifier rejects all JOSE `crit` headers because this implementation supports no critical extensions, and normalizes JWKS dependency failures into `InvalidIdentityToken`.
- Injected Supabase REST HTTP clients receive the configured per-request timeout, including clients configured without a default timeout.
- PyJWT is constrained to `>=2.15.1` to include current upstream JWT/JWKS parsing hardening.
- Organization authorization requires an active membership, an active organization, an allowed role, and matching user and organization IDs.
- The concrete Supabase REST membership adapter sends the caller's bearer token and the publishable project key. It queries the caller's membership joined to organization status, so Supabase RLS scopes the read. It does not use a service-role credential.
- Owner/admin authorization requires `aal2` by default.
- Invitation helpers generate high-entropy tokens, store only SHA-256 digests, and compare digests in constant time.
- Unit tests cover JWT claims and algorithms, wrong-signing-key rejection, unsupported critical headers, JWKS dependency failure normalization, MFA assurance, membership boundaries, invitation tokens, and REST timeout/RLS behavior.

## Explicitly not implemented yet

This is a library-level foundation, not a production identity integration.

1. No FastAPI routes or dependencies are wired to this verifier or repository yet.
2. Invitation creation, acceptance, expiry, revocation, and single-use consumption are not implemented as atomic database workflows.
3. Organization creation and owner-membership assignment are not implemented.
4. Session revocation and user-ban checks are not implemented. Sensitive operations need an explicit live-session strategy; local JWT signature validation alone does not immediately invalidate an already-issued token.
5. Public account workflows and lifecycle handling are not implemented.
6. No live HTTP integration test against Supabase has been run; only schema, policy, and privilege inspection has been completed.
7. The project's active JWT signing mode has not yet been confirmed. Do not enable the asymmetric JWKS verifier in production until that is checked. For legacy HS256 tokens, Supabase recommends validating against the Auth server's `/auth/v1/user` endpoint rather than adding an HS256 fallback with the project secret.

## Live Supabase checks performed

- Project reports `ACTIVE_HEALTHY`.
- `profiles`, `organizations`, and `organization_memberships` exist with RLS enabled; `private.organization_invitations` exists with RLS enabled.
- Authenticated users have SELECT grants on organizations and memberships, but no INSERT, UPDATE, or DELETE grants on those tables. Anonymous users have no SELECT grant on these tables.
- The membership SELECT policy scopes rows to `auth.uid() = user_id`; the organization SELECT policy requires an active membership.
- The invitation table has no client grants and no RLS policy; it is inaccessible to `anon` and `authenticated`, which is intentional for this server-only table. The security advisor reports the missing policy as an informational finding; client roles have no table privileges.
- No rows currently exist in the identity tables.

## Security constraints for the next increment

- Never trust browser-supplied organization IDs, roles, plans, or admin flags without server-side authorization.
- Never use `raw_user_meta_data` for authorization.
- Do not expose Supabase service-role or secret credentials to client code.
- Do not add HS256 fallback using the Supabase JWT secret.
- Keep the JWKS cache short (at most ten minutes) and support signing-key rotation.
- Keep invitation acceptance transactional so expiry, revocation, and single-use consumption cannot race.
- Preserve LTA's existing pre-execution audit gate. This branch does not add a provider execution path.

## Validation required before merge

- Run the focused identity unit tests and the full existing pytest suite.
- Run dependency and secret scanning.
- Add concrete repository and route integration tests against a non-production Supabase test project.
- Prove cross-tenant denial, suspended membership denial, organization suspension denial, role escalation denial, MFA downgrade denial, invitation replay denial, and zero provider calls when LTA's required pre-execution audit write fails.
- Obtain independent security review on the exact final PR head.

No production deployment or merge is requested.

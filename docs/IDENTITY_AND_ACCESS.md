# Truvell Identity and Access Foundation

**Status:** Database foundation applied to Supabase project `Lucid-Truth-Audit-` on 2026-12-23. Application integration is not yet complete.

## Architecture boundaries

- **Truvell Public** and **Truvell Business** are separate user experiences.
- Both authenticate through the same Supabase Auth project initially.
- Business organization membership and role assignment are server-authoritative.
- LTA remains the mandatory policy/governance enforcement gateway for AI requests from either interface.
- Turso remains the durable LTA evidence ledger. Supabase Auth audit events and application access events are not substitutes for LTA's cryptographically linked evidence records.

Authentication does not imply authorization. A valid Supabase session alone never grants access to a Business tenant.

## Database objects

| Object | Schema | Purpose | Client access |
|---|---|---|---|
| `profiles` | public | Non-sensitive user profile fields keyed to `auth.users.id` | Own row only |
| `organizations` | public | Business tenant metadata | Read only for active members |
| `organization_memberships` | public | Tenant membership and role assignments | Read own membership rows only |
| `organization_invitations` | private | Invitation hashes, expiry and lifecycle | No client access; server only |

Roles currently modelled: `owner`, `admin`, `member`, `auditor`, `billing`. Invitation roles intentionally exclude `owner`; ownership transfer must be a separate privileged workflow.

## Security properties

- RLS is enabled on all four application tables.
- No `anon` grants are provided.
- Client membership access is read-only and scoped to the caller's own `user_id`.
- Organization reads require an active membership.
- Invitation records live in an unexposed `private` schema with no client grants or policies. The absence of a policy is intentional fail-closed behavior.
- Invitation tokens are stored as SHA-256 hashes, never as raw tokens.
- User-editable `raw_user_meta_data` must never drive authorization.
- Never expose Supabase secret/service-role keys or LTA credentials in browser code.
- Business administrative writes must be performed by authenticated backend services after validating JWT issuer, signature, expiry, audience, user status, organization membership, role and (where required) MFA assurance level.
- Supabase service-role access bypasses RLS. Restrict it to trusted backend code and narrow operations.

## Required application work before launch

1. Implement server-side Supabase JWT verification for every protected API route.
2. Implement organization creation as a single backend transaction that creates the tenant and its initial `owner` membership. Do not permit direct client inserts to either table.
3. Implement invitation creation, acceptance, expiry, revocation and replay protection in a server-only service. Hash high-entropy random invitation tokens with SHA-256 before storage; compare in constant time at the service boundary.
4. Implement role authorization server-side. Do not trust role, tenant, plan or admin values supplied by the browser or user metadata.
5. Require MFA (`aal2`) for privileged Business administration and sensitive operations; enforce this in the backend, not only the UI.
6. Ensure Public and Business AI requests both call the same LTA pre-execution enforcement path. Reject or fail closed if governance is unavailable according to the LTA policy.
7. Add integration tests for cross-tenant access, role escalation, invitation replay/expiry, suspended users/memberships, missing/invalid JWT, and MFA downgrade.
8. Add access-event logging with minimal necessary personal data. Do not duplicate or weaken the Turso evidence ledger.
9. Add database migration files through the Supabase CLI workflow and verify local/remote migration parity before future production schema changes.

## Verification snapshot

The Supabase project was reported `ACTIVE_HEALTHY`. On 2026-12-23 the applied migrations were:
- `20261223100806_truvell_identity_access_foundation`
- `20261223100821_truvell_identity_fk_indexes`

Post-migration inspection confirmed the four tables exist, all have RLS enabled, and no application rows exist yet. Supabase security/performance/health checks completed. The only security lint notice is the intentional no-policy state on the private invitations table; it remains inaccessible to client roles. Unused-index notices are expected while the tables are empty. These checks are not a penetration test or proof of regulatory compliance.

## Release gate

Do not call identity integration production-ready until the backend workflows, MFA enforcement, tenant isolation tests, migration parity, and LTA request-path integration are implemented and independently verified.

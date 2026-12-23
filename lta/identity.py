"""Supabase identity verification and organization authorization primitives.

This module deliberately does not treat JWT metadata as tenant authorization.
Business access is resolved from server-authoritative membership records.
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit
from uuid import UUID

import jwt
from jwt import PyJWKClient


ASYMMETRIC_JWT_ALGORITHMS = (
    "ES256",
    "ES384",
    "ES512",
    "RS256",
    "RS384",
    "RS512",
    "EdDSA",
)
BUSINESS_ROLES = frozenset({"owner", "admin", "member", "auditor", "billing"})
ADMIN_ROLES = frozenset({"owner", "admin"})


class IdentityError(Exception):
    """Base class for safe, caller-facing identity failures."""


class InvalidIdentityToken(IdentityError):
    """The supplied bearer token is absent, invalid, or not a Supabase user token."""


class InsufficientAssurance(IdentityError):
    """The authenticated session does not meet the required MFA assurance level."""


class OrganizationAccessDenied(IdentityError):
    """The principal has no active membership with the requested organization role."""


@dataclass(frozen=True, slots=True)
class Principal:
    user_id: UUID
    assurance_level: str | None
    session_id: UUID | None


@dataclass(frozen=True, slots=True)
class OrganizationMembership:
    organization_id: UUID
    user_id: UUID
    role: str
    status: str
    organization_status: str


class MembershipRepository(Protocol):
    async def get_membership(
        self, *, user_id: UUID, organization_id: UUID
    ) -> OrganizationMembership | None:
        """Return membership joined to its organization status, or None."""



class MembershipLookupUnavailable(IdentityError):
    """The authoritative membership service could not safely answer the lookup."""


class SupabaseRESTMembershipRepository:
    """Read the caller's membership through Supabase REST under that caller's RLS.

    The publishable key identifies the project; the user's access token is the
    Authorization credential. No service-role credential is accepted or used.
    """

    def __init__(
        self,
        supabase_url: str,
        publishable_key: str,
        access_token: str,
        *,
        timeout_seconds: float = 5.0,
        http_client: object | None = None,
    ) -> None:
        parsed = urlsplit(supabase_url.strip())
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("SUPABASE_URL must be a clean HTTPS project URL")
        publishable_key = publishable_key.strip()
        access_token = access_token.strip()
        if not publishable_key or any(ch in publishable_key for ch in "\r\n"):
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is invalid")
        if not access_token or any(ch in access_token for ch in "\r\n"):
            raise ValueError("A valid user access token is required")
        if not 0.1 <= timeout_seconds <= 15:
            raise ValueError("Supabase request timeout must be between 0.1 and 15 seconds")
        base_url = supabase_url.strip().rstrip("/")
        self._endpoint = f"{base_url}/rest/v1/organization_memberships"
        self._publishable_key = publishable_key
        self._access_token = access_token
        self._timeout_seconds = timeout_seconds
        self._http_client = http_client

    async def get_membership(
        self, *, user_id: UUID, organization_id: UUID
    ) -> OrganizationMembership | None:
        """Fetch exactly one matching membership; rely on RLS for row isolation."""
        import httpx

        headers = {
            "apikey": self._publishable_key,
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/json",
        }
        params = {
            "select": "organization_id,user_id,role,status,organizations!inner(status)",
            "user_id": f"eq.{user_id}",
            "organization_id": f"eq.{organization_id}",
            "limit": "2",
        }

        try:
            if self._http_client is None:
                async with httpx.AsyncClient(
                    timeout=self._timeout_seconds,
                    follow_redirects=False,
                ) as client:
                    response = await client.get(
                        self._endpoint, headers=headers, params=params
                    )
            else:
                response = await self._http_client.get(
                    self._endpoint,
                    headers=headers,
                    params=params,
                    timeout=self._timeout_seconds,
                )
            response.raise_for_status()
            rows = response.json()
        except (httpx.HTTPError, ValueError, TypeError) as exc:
            raise MembershipLookupUnavailable(
                "Organization membership could not be verified"
            ) from exc

        if not isinstance(rows, list) or len(rows) > 1:
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            )
        if not rows:
            return None

        row = rows[0]
        if not isinstance(row, dict):
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            )
        organization = row.get("organizations")
        if isinstance(organization, list):
            if len(organization) != 1:
                raise MembershipLookupUnavailable(
                    "Organization membership response was invalid"
                )
            organization = organization[0]
        if not isinstance(organization, dict):
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            )

        try:
            membership = OrganizationMembership(
                organization_id=UUID(str(row["organization_id"])),
                user_id=UUID(str(row["user_id"])),
                role=str(row["role"]),
                status=str(row["status"]),
                organization_status=str(organization["status"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            ) from exc

        if (
            membership.user_id != user_id
            or membership.organization_id != organization_id
        ):
            raise MembershipLookupUnavailable(
                "Organization membership response did not match the request"
            )
        return membership


class SupabaseJWTVerifier:
    """Verify Supabase Auth access tokens against the project's asymmetric JWKS."""

    def __init__(
        self,
        supabase_url: str,
        *,
        audience: str = "authenticated",
        jwks_cache_seconds: int = 300,
        leeway_seconds: int = 15,
        jwks_client: PyJWKClient | None = None,
    ) -> None:
        parsed = urlsplit(supabase_url.strip())
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.path not in ("", "/")
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("SUPABASE_URL must be a clean HTTPS project URL")
        if not 1 <= jwks_cache_seconds <= 600:
            raise ValueError("JWKS cache lifetime must be between 1 and 600 seconds")
        if not 0 <= leeway_seconds <= 60:
            raise ValueError("JWT clock leeway must be between 0 and 60 seconds")
        if not audience:
            raise ValueError("JWT audience must not be empty")

        self.issuer = f"{supabase_url.strip().rstrip('/')}/auth/v1"
        self.audience = audience.strip()
        self.leeway_seconds = leeway_seconds
        self._jwks_client = jwks_client or PyJWKClient(
            f"{self.issuer}/.well-known/jwks.json",
            cache_jwk_set=True,
            lifespan=jwks_cache_seconds,
            timeout=5,
        )

    def verify(self, token: str) -> Principal:
        """Validate signature, issuer, audience, lifetime, and user-token claims."""
        if not isinstance(token, str) or not token or len(token) > 16_384:
            raise InvalidIdentityToken("Invalid bearer token")

        try:
            header = jwt.get_unverified_header(token)
            algorithm = header.get("alg")
            if algorithm not in ASYMMETRIC_JWT_ALGORITHMS:
                raise InvalidIdentityToken("Unsupported token signing algorithm")
            # This verifier implements no JOSE critical extensions. Reject the
            # parameter entirely rather than silently ignoring required semantics.
            if "crit" in header:
                raise InvalidIdentityToken("Unsupported critical token header")
            if header.get("typ") not in (None, "JWT"):
                raise InvalidIdentityToken("Invalid token type")
            if not isinstance(header.get("kid"), str) or not header["kid"]:
                raise InvalidIdentityToken("Missing signing key identifier")

            try:
                signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            except Exception as exc:
                # Keep third-party JWKS parsing/network failures inside the
                # identity error contract; callers must fail closed uniformly.
                raise InvalidIdentityToken("Signing key could not be verified") from exc
            key_algorithm = getattr(signing_key, "algorithm_name", algorithm)
            if key_algorithm != algorithm:
                raise InvalidIdentityToken("Signing key algorithm mismatch")

            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=[algorithm],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway_seconds,
                options={
                    "require": ["exp", "iat", "sub", "iss", "aud"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
            if claims.get("role") != "authenticated":
                raise InvalidIdentityToken("Token is not an authenticated user session")

            user_id = UUID(str(claims["sub"]))
            raw_session_id = claims.get("session_id")
            session_id = UUID(str(raw_session_id)) if raw_session_id else None
            assurance = claims.get("aal")
            if assurance is not None and not isinstance(assurance, str):
                raise InvalidIdentityToken("Invalid assurance claim")
            return Principal(
                user_id=user_id,
                assurance_level=assurance,
                session_id=session_id,
            )
        except InvalidIdentityToken:
            raise
        except (jwt.PyJWTError, KeyError, TypeError, ValueError, RecursionError) as exc:
            raise InvalidIdentityToken("Invalid bearer token") from exc


def require_aal2(principal: Principal) -> None:
    """Require Supabase's second-factor assurance level for sensitive actions."""
    if principal.assurance_level != "aal2":
        raise InsufficientAssurance("Multi-factor authentication is required")


async def authorize_organization(
    principal: Principal,
    organization_id: UUID,
    repository: MembershipRepository,
    *,
    allowed_roles: frozenset[str] = BUSINESS_ROLES,
    require_aal2_for_admin: bool = True,
) -> OrganizationMembership:
    """Resolve organization access from active server-side membership records."""
    if not allowed_roles or not allowed_roles.issubset(BUSINESS_ROLES):
        raise ValueError("allowed_roles contains an unsupported business role")

    membership = await repository.get_membership(
        user_id=principal.user_id,
        organization_id=organization_id,
    )
    if (
        membership is None
        or membership.user_id != principal.user_id
        or membership.organization_id != organization_id
        or membership.status != "active"
        or membership.organization_status != "active"
        or membership.role not in allowed_roles
    ):
        # Use one response for missing, suspended, and unauthorized memberships.
        raise OrganizationAccessDenied("Active organization access is required")

    if require_aal2_for_admin and membership.role in ADMIN_ROLES:
        require_aal2(principal)
    return membership


def create_invitation_token() -> tuple[str, str]:
    """Return a high-entropy raw invitation token and its SHA-256 storage digest."""
    token = secrets.token_urlsafe(32)
    return token, hash_invitation_token(token)


def hash_invitation_token(token: str) -> str:
    if not isinstance(token, str) or not token or len(token) > 512:
        raise ValueError("Invalid invitation token")
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def verify_invitation_token(token: str, stored_digest: str) -> bool:
    """Constant-time comparison; expiry, revocation, and single-use remain transactional."""
    if not isinstance(stored_digest, str) or len(stored_digest) != 64:
        return False
    try:
        expected = bytes.fromhex(stored_digest)
    except ValueError:
        return False
    try:
        actual = bytes.fromhex(hash_invitation_token(token))
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected)

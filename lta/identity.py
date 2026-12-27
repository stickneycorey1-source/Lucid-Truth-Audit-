"""Supabase identity verification and organization authorization primitives.

This module deliberately does not treat JWT metadata as tenant authorization.
Business access is resolved from server-authoritative membership records.
"""
from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import math
import secrets
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.parse import urlsplit
from uuid import UUID

import jwt
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from jwt import PyJWK, PyJWKClient, PyJWKClientError

logger = logging.getLogger(__name__)

ASYMMETRIC_JWT_ALGORITHMS = (
    "ES256",
    "ES384",
    "ES512",
    "RS256",
    "RS384",
    "RS512",
    "EdDSA",
)
_EC_CURVES_BY_ALGORITHM = {
    "ES256": "secp256r1",
    "ES384": "secp384r1",
    "ES512": "secp521r1",
}
_RSA_ALGORITHMS = frozenset({"RS256", "RS384", "RS512"})
_FORBIDDEN_KEY_HEADERS = ("jku", "jwk", "x5u", "x5c")
_ALLOWED_AAL_VALUES = frozenset({"aal1", "aal2"})
BUSINESS_ROLES = frozenset({"owner", "admin", "member", "auditor", "billing"})
ADMIN_ROLES = frozenset({"owner", "admin"})
MAX_TIMEOUT_SECONDS = 15.0
MAX_TOKEN_LENGTH = 16_384
MAX_KID_LENGTH = 128
MAX_JWKS_BYTES = 262_144
DEFAULT_JWKS_MIN_REFRESH_SECONDS = 10.0
MIN_RSA_KEY_BITS = 2048


class IdentityError(Exception):
    """Base class for safe, caller-facing identity failures."""


class InvalidIdentityToken(IdentityError):
    """The supplied bearer token is absent, invalid, or not a Supabase user token."""


class InsufficientAssurance(IdentityError):
    """The authenticated session does not meet the required MFA assurance level."""


class OrganizationAccessDenied(IdentityError):
    """The principal has no active membership with the requested organization role."""


class MembershipLookupUnavailable(IdentityError):
    """The authoritative membership service could not safely answer the lookup."""


class MembershipDataIntegrityError(MembershipLookupUnavailable):
    """Authoritative membership records violated cardinality or tenant-binding invariants."""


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


def _has_forbidden_token_chars(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)


def _coerce_positive_finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{label} must be a positive finite number")  # noqa: TRY004
    try:
        numeric = float(value)
    except OverflowError:
        raise ValueError(f"{label} must be a positive finite number") from None
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise ValueError(f"{label} must be a positive finite number")
    return numeric


def require_timeout(
    value: object, *, maximum: float | None = MAX_TIMEOUT_SECONDS
) -> float:
    """Validate that a timeout is a positive finite number within policy bounds."""
    bound = (
        None
        if maximum is None
        else _coerce_positive_finite_float(maximum, "maximum timeout")
    )
    numeric = _coerce_positive_finite_float(value, "timeout")
    if bound is not None and numeric > bound:
        raise ValueError("timeout must be a positive finite number within bounds")
    return numeric


def normalize_supabase_url(supabase_url: str) -> str:
    """Validate and return the canonical HTTPS origin for a Supabase project."""
    if not isinstance(supabase_url, str):
        raise ValueError("SUPABASE_URL must be a clean HTTPS project URL")  # noqa: TRY004
    cleaned = supabase_url.strip()
    if not cleaned or _has_forbidden_token_chars(cleaned):
        raise ValueError("SUPABASE_URL must be a clean HTTPS project URL")

    parsed = urlsplit(cleaned)
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("SUPABASE_URL must be a clean HTTPS project URL") from None

    hostname = parsed.hostname
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or not hostname
        or "@" in parsed.netloc
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("SUPABASE_URL must be a clean HTTPS project URL")

    lower_host = hostname.lower()
    host_literal = f"[{lower_host}]" if ":" in lower_host else lower_host
    port_suffix = f":{port}" if port is not None else ""
    return f"https://{host_literal}{port_suffix}"


def _decode_jwt_payload_if_compact(raw: str) -> dict[str, object] | None:
    """Decode compact-JWS payload solely for fail-closed credential rejection.

    Never used for authentication or authorization; rejects service-role, anon,
    anonymous, or subject-mismatched credentials before outbound requests.
    """
    if raw.count(".") != 2:
        return None
    parts = raw.split(".")
    if any(not part for part in parts):
        raise ValueError("Invalid JWT credential format")
    try:
        header_raw = base64.urlsafe_b64decode(
            (parts[0] + "=" * (-len(parts[0]) % 4)).encode("ascii")
        )
        payload_raw = base64.urlsafe_b64decode(
            (parts[1] + "=" * (-len(parts[1]) % 4)).encode("ascii")
        )
        header = json.loads(header_raw.decode("utf-8"))
        payload = json.loads(payload_raw.decode("utf-8"))
    except (UnicodeEncodeError, UnicodeDecodeError, ValueError, TypeError):
        raise ValueError("Invalid JWT credential format") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("Invalid JWT credential format")  # noqa: TRY004
    return payload


def _require_non_empty_stripped_str(value: object, message: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(message)
    return value


def _validate_public_key_for_algorithm(public_key: object, algorithm: str) -> None:
    expected_curve = _EC_CURVES_BY_ALGORITHM.get(algorithm)
    if expected_curve is not None:
        curve = getattr(public_key, "curve", None)
        if (
            not isinstance(public_key, ec.EllipticCurvePublicKey)
            or getattr(curve, "name", None) != expected_curve
        ):
            raise InvalidIdentityToken("Signing key curve mismatch")
        return

    if algorithm in _RSA_ALGORITHMS:
        if (
            not isinstance(public_key, rsa.RSAPublicKey)
            or public_key.key_size < MIN_RSA_KEY_BITS
        ):
            raise InvalidIdentityToken("Signing key type or strength mismatch")
        return

    if algorithm == "EdDSA":
        if not isinstance(
            public_key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)
        ):
            raise InvalidIdentityToken("Signing key type mismatch")
        return

    raise InvalidIdentityToken("Unsupported token signing algorithm")


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"JWKS redirect refused ({code})",
            headers,
            fp,
        )


class _BoundedPyJWKClient(PyJWKClient):
    """PyJWKClient enforcing no redirects, size cap, deadline, and refresh cooldown."""

    def __init__(
        self,
        uri: str,
        *,
        cache_jwk_set: bool = True,
        lifespan: float = 300,
        headers: dict[str, Any] | None = None,
        timeout: float = 5.0,
        min_refresh_seconds: float = DEFAULT_JWKS_MIN_REFRESH_SECONDS,
        max_response_bytes: int = MAX_JWKS_BYTES,
    ) -> None:
        super().__init__(
            uri,
            cache_jwk_set=cache_jwk_set,
            lifespan=lifespan,
            headers=headers,
            timeout=timeout,
        )
        self._min_refresh_seconds = min_refresh_seconds
        self.max_response_bytes = max_response_bytes
        self._refresh_lock = threading.Lock()
        self._last_fetch_monotonic: float | None = None

    def fetch_data(self) -> Any:
        timeout = require_timeout(self.timeout, maximum=None)
        deadline = time.monotonic() + timeout
        request = urllib.request.Request(url=self.uri, headers=self.headers)
        opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=self.ssl_context),
            _NoRedirectHandler(),
        )
        try:
            with opener.open(request, timeout=timeout) as response:
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared_size = int(content_length)
                    except ValueError:
                        declared_size = -1
                    if declared_size > self.max_response_bytes:
                        raise ValueError("JWKS response exceeded maximum size")

                chunks: list[bytes] = []
                total = 0
                while True:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError("JWKS fetch exceeded deadline")
                    read_size = min(16_384, self.max_response_bytes + 1 - total)
                    chunk = response.read(read_size)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > self.max_response_bytes:
                        raise ValueError("JWKS response exceeded maximum size")
                    chunks.append(chunk)
                raw = b"".join(chunks)
        except urllib.error.HTTPError as exc:
            exc.close()
            raise

        jwk_set = json.loads(raw.decode("utf-8"))
        if not isinstance(jwk_set, dict):
            raise PyJWKClientError("The JWKS endpoint did not return a JSON object")

        if self.jwk_set_cache is not None:
            self.jwk_set_cache.put(jwk_set)
        self._last_fetch_monotonic = time.monotonic()
        return jwk_set

    def get_signing_key(self, kid: str) -> PyJWK:
        with self._refresh_lock:
            signing_keys = self.get_signing_keys(refresh=False)
            signing_key = self.match_kid(signing_keys, kid)
            if signing_key is not None:
                return signing_key

            now = time.monotonic()
            can_refresh = (
                self._last_fetch_monotonic is None
                or (now - self._last_fetch_monotonic) >= self._min_refresh_seconds
            )
            if can_refresh:
                self._last_fetch_monotonic = now
                signing_keys = self.get_signing_keys(refresh=True)
                signing_key = self.match_kid(signing_keys, kid)
                if signing_key is not None:
                    return signing_key

            raise PyJWKClientError(
                f'Unable to find a signing key that matches: "{kid}"'
            )


async def _get_with_timeout(
    client: object,
    endpoint: str,
    *,
    headers: dict[str, str],
    params: dict[str, str],
    timeout_seconds: float,
) -> object:
    """Issue a GET request enforcing a hard deadline even if the client ignores timeout."""
    timeout = require_timeout(timeout_seconds)
    try:
        return await asyncio.wait_for(
            client.get(  # type: ignore[attr-defined]
                endpoint,
                headers=headers,
                params=params,
                timeout=timeout,
            ),
            timeout=timeout,
        )
    except Exception:  # noqa: BLE001 - fail closed; BaseException/CancelledError propagate
        raise MembershipLookupUnavailable(
            "Organization membership could not be verified"
        ) from None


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
        expected_user_id: UUID | None = None,
    ) -> None:
        base_url = normalize_supabase_url(supabase_url)
        if not isinstance(publishable_key, str) or not isinstance(access_token, str):
            raise ValueError("Supabase credentials must be strings")  # noqa: TRY004
        publishable_key = publishable_key.strip()
        access_token = access_token.strip()
        if (
            not publishable_key
            or len(publishable_key) > MAX_TOKEN_LENGTH
            or _has_forbidden_token_chars(publishable_key)
        ):
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is invalid")
        if publishable_key.startswith("sb_secret_"):
            raise ValueError("SUPABASE_PUBLISHABLE_KEY must not be a secret key")
        try:
            publishable_payload = _decode_jwt_payload_if_compact(publishable_key)
        except ValueError:
            raise ValueError("SUPABASE_PUBLISHABLE_KEY is invalid") from None
        if publishable_payload is not None and publishable_payload.get("role") in (
            "service_role",
            "authenticated",
        ):
            raise ValueError(
                "SUPABASE_PUBLISHABLE_KEY must not be a service-role or user credential"
            )

        if (
            not access_token
            or len(access_token) > MAX_TOKEN_LENGTH
            or _has_forbidden_token_chars(access_token)
        ):
            raise ValueError("A valid user access token is required")
        if (
            access_token.startswith(("sb_secret_", "sb_publishable_"))
            or access_token == publishable_key
        ):
            raise ValueError("A valid user access token is required")

        token_user_id: UUID | None = None
        token_payload = _decode_jwt_payload_if_compact(access_token)
        if token_payload is not None:
            if token_payload.get("role") != "authenticated":
                raise ValueError("Access token must represent an authenticated user")
            is_anonymous = token_payload.get("is_anonymous")
            if is_anonymous is not None and is_anonymous is not False:
                raise ValueError("Anonymous sessions are not permitted")
            raw_sub = token_payload.get("sub")
            try:
                sub_str = _require_non_empty_stripped_str(
                    raw_sub, "Access token subject must be a UUID string"
                )
                token_user_id = UUID(sub_str)
            except ValueError:
                raise ValueError("Access token subject must be a UUID string") from None

        if expected_user_id is not None:
            if not isinstance(expected_user_id, UUID):
                raise ValueError("expected_user_id must be a UUID")
            if token_user_id is not None and token_user_id != expected_user_id:
                raise ValueError("Access token subject does not match expected_user_id")

        self._timeout_seconds = require_timeout(timeout_seconds)
        if http_client is not None and bool(
            getattr(http_client, "follow_redirects", False)
        ):
            raise ValueError("HTTP client must not follow redirects")

        self._endpoint = f"{base_url}/rest/v1/organization_memberships"
        self._publishable_key = publishable_key
        self._access_token = access_token
        self._token_user_id = token_user_id
        self._expected_user_id = (
            expected_user_id if expected_user_id is not None else token_user_id
        )
        self._http_client = http_client

    async def get_membership(
        self, *, user_id: UUID, organization_id: UUID
    ) -> OrganizationMembership | None:
        """Fetch exactly one matching membership; rely on RLS for row isolation."""
        if not isinstance(user_id, UUID) or not isinstance(organization_id, UUID):
            raise TypeError("user_id and organization_id must be UUID instances")
        if self._expected_user_id is not None and user_id != self._expected_user_id:
            logger.error(
                "Security integrity anomaly: organization membership principal or tenant identifier mismatch"
            )
            raise MembershipDataIntegrityError(
                "Access token subject did not match requested user"
            )

        headers = {
            "apikey": self._publishable_key,
            "Authorization": f"Bearer {self._access_token}",
            "Accept": "application/json",
        }
        params = {
            "select": "organization_id,user_id,role,status,organizations!inner(status)",
            "user_id": f"eq.{user_id}",
            "organization_id": f"eq.{organization_id}",
            # Bounded two-row read deliberately detects duplicate-row uniqueness/RLS
            # anomalies rather than silently truncating conflicting rows with limit=1.
            "limit": "2",
        }

        try:
            if self._http_client is None:
                import httpx

                async with httpx.AsyncClient(
                    timeout=self._timeout_seconds,
                    follow_redirects=False,
                ) as client:
                    response = await _get_with_timeout(
                        client,
                        self._endpoint,
                        headers=headers,
                        params=params,
                        timeout_seconds=self._timeout_seconds,
                    )
            else:
                response = await _get_with_timeout(
                    self._http_client,
                    self._endpoint,
                    headers=headers,
                    params=params,
                    timeout_seconds=self._timeout_seconds,
                )
            response.raise_for_status()  # type: ignore[attr-defined]
            rows = response.json()  # type: ignore[attr-defined]
        except MembershipLookupUnavailable:
            raise
        except Exception:  # noqa: BLE001 - fail closed; BaseException/CancelledError propagate
            raise MembershipLookupUnavailable(
                "Organization membership could not be verified"
            ) from None

        if not isinstance(rows, list):
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            )
        if len(rows) > 1:
            logger.error(
                "Security integrity anomaly: multiple organization membership rows returned for a single principal-organization lookup"
            )
            raise MembershipDataIntegrityError(
                "Multiple organization membership records returned"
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
            raw_org_id = _require_non_empty_stripped_str(
                row["organization_id"], "invalid organization_id"
            )
            raw_user_id = _require_non_empty_stripped_str(
                row["user_id"], "invalid user_id"
            )
            role = _require_non_empty_stripped_str(row["role"], "invalid role")
            status = _require_non_empty_stripped_str(row["status"], "invalid status")
            organization_status = _require_non_empty_stripped_str(
                organization["status"], "invalid organization status"
            )
            membership = OrganizationMembership(
                organization_id=UUID(raw_org_id),
                user_id=UUID(raw_user_id),
                role=role,
                status=status,
                organization_status=organization_status,
            )
        except (KeyError, TypeError, ValueError):
            raise MembershipLookupUnavailable(
                "Organization membership response was invalid"
            ) from None

        if (
            membership.user_id != user_id
            or membership.organization_id != organization_id
        ):
            logger.error(
                "Security integrity anomaly: organization membership principal or tenant identifier mismatch"
            )
            raise MembershipDataIntegrityError(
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
        jwks_timeout_seconds: float = 5.0,
        jwks_min_refresh_seconds: float = DEFAULT_JWKS_MIN_REFRESH_SECONDS,
        leeway_seconds: int = 15,
        jwks_client: PyJWKClient | None = None,
    ) -> None:
        base_url = normalize_supabase_url(supabase_url)
        if (
            isinstance(jwks_cache_seconds, bool)
            or not isinstance(jwks_cache_seconds, int)
            or not 1 <= jwks_cache_seconds <= 600
        ):
            raise ValueError("JWKS cache lifetime must be between 1 and 600 seconds")
        self._jwks_timeout_seconds = require_timeout(jwks_timeout_seconds)
        if isinstance(jwks_min_refresh_seconds, bool) or not isinstance(
            jwks_min_refresh_seconds, (int, float)
        ):
            raise ValueError("JWKS minimum refresh interval must be a finite number")  # noqa: TRY004
        try:
            min_refresh = float(jwks_min_refresh_seconds)
        except OverflowError:
            raise ValueError(
                "JWKS minimum refresh interval must be a finite number"
            ) from None
        if not math.isfinite(min_refresh) or not 0.0 <= min_refresh <= jwks_cache_seconds:
            raise ValueError(
                "JWKS minimum refresh interval must be between 0 and jwks_cache_seconds"
            )
        if (
            isinstance(leeway_seconds, bool)
            or not isinstance(leeway_seconds, int)
            or not 0 <= leeway_seconds <= 60
        ):
            raise ValueError("JWT clock leeway must be between 0 and 60 seconds")
        if not isinstance(audience, str) or not audience.strip():
            raise ValueError("JWT audience must not be empty")
        if jwks_client is not None and (
            isinstance(jwks_client, PyJWKClient) or hasattr(jwks_client, "timeout")
        ):
            require_timeout(getattr(jwks_client, "timeout", None))

        self.issuer = f"{base_url}/auth/v1"
        self.audience = audience.strip()
        self.leeway_seconds = leeway_seconds
        self._jwks_client = jwks_client or _BoundedPyJWKClient(
            f"{self.issuer}/.well-known/jwks.json",
            cache_jwk_set=True,
            lifespan=jwks_cache_seconds,
            timeout=self._jwks_timeout_seconds,
            min_refresh_seconds=min_refresh,
        )

    def verify(self, token: str) -> Principal:
        """Validate signature, issuer, audience, lifetime, and user-token claims.

        Blocking network I/O when refreshing JWKS: call via asyncio.to_thread
        from async routes.
        """
        if (
            not isinstance(token, str)
            or not token
            or len(token) > MAX_TOKEN_LENGTH
            or _has_forbidden_token_chars(token)
        ):
            raise InvalidIdentityToken("Invalid bearer token")

        try:
            header = jwt.get_unverified_header(token)
            if not isinstance(header, dict):
                raise InvalidIdentityToken("Invalid token header")
            if "crit" in header:
                raise InvalidIdentityToken("Unsupported critical header")
            if any(name in header for name in _FORBIDDEN_KEY_HEADERS):
                raise InvalidIdentityToken("Unsupported key header")
            algorithm = header.get("alg")
            if (
                not isinstance(algorithm, str)
                or algorithm not in ASYMMETRIC_JWT_ALGORITHMS
            ):
                raise InvalidIdentityToken("Unsupported token signing algorithm")
            if header.get("typ") not in (None, "JWT"):
                raise InvalidIdentityToken("Invalid token type")
            kid = header.get("kid")
            if (
                not isinstance(kid, str)
                or not kid.strip()
                or kid != kid.strip()
                or len(kid) > MAX_KID_LENGTH
                or _has_forbidden_token_chars(kid)
            ):
                raise InvalidIdentityToken("Missing signing key identifier")

            signing_key = self._jwks_client.get_signing_key_from_jwt(token)
            # No fallback to the token's own alg claim.
            if getattr(signing_key, "algorithm_name", None) != algorithm:
                raise InvalidIdentityToken("Signing key algorithm mismatch")
            _validate_public_key_for_algorithm(
                getattr(signing_key, "key", None), algorithm
            )

            claims = jwt.decode(
                token,
                signing_key.key,
                algorithms=[algorithm],
                audience=self.audience,
                issuer=self.issuer,
                leeway=self.leeway_seconds,
                options={
                    "require": ["exp", "iat", "sub", "iss", "aud", "role"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_nbf": True,
                    "verify_aud": True,
                    "verify_iss": True,
                },
            )
            for time_claim in ("exp", "iat", "nbf"):
                if time_claim in claims and isinstance(claims[time_claim], bool):
                    raise InvalidIdentityToken("Invalid token timestamp claim")
            if claims.get("role") != "authenticated":
                raise InvalidIdentityToken("Token is not an authenticated user session")
            is_anonymous = claims.get("is_anonymous")
            if is_anonymous is not None and is_anonymous is not False:
                raise InvalidIdentityToken("Anonymous sessions are not permitted")

            raw_sub = claims["sub"]
            if (
                not isinstance(raw_sub, str)
                or not raw_sub.strip()
                or raw_sub != raw_sub.strip()
            ):
                raise InvalidIdentityToken("Invalid subject claim")
            user_id = UUID(raw_sub)

            raw_session_id = claims.get("session_id")
            if raw_session_id is None:
                session_id = None
            else:
                if (
                    not isinstance(raw_session_id, str)
                    or not raw_session_id.strip()
                    or raw_session_id != raw_session_id.strip()
                ):
                    raise InvalidIdentityToken("Invalid session identifier claim")
                session_id = UUID(raw_session_id)

            assurance = claims.get("aal")
            if assurance is not None and (
                not isinstance(assurance, str) or assurance not in _ALLOWED_AAL_VALUES
            ):
                raise InvalidIdentityToken("Invalid assurance claim")

            return Principal(
                user_id=user_id,
                assurance_level=assurance,
                session_id=session_id,
            )
        except InvalidIdentityToken:
            raise
        except Exception:  # noqa: BLE001 - normalize dependency failures without chaining
            # "from None" keeps library detail and key material out of chained tracebacks.
            raise InvalidIdentityToken("Unable to verify token") from None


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
    if (
        not isinstance(principal, Principal)
        or not isinstance(principal.user_id, UUID)
        or not isinstance(organization_id, UUID)
    ):
        raise TypeError("principal and organization_id must have valid types")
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

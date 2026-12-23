from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from lta.identity import (
    InsufficientAssurance,
    InvalidIdentityToken,
    OrganizationAccessDenied,
    OrganizationMembership,
    SupabaseJWTVerifier,
    authorize_organization,
    create_invitation_token,
    hash_invitation_token,
    require_aal2,
    verify_invitation_token,
)


@pytest.fixture()
def signing_material(monkeypatch):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    def resolve_key(self, token):
        return SimpleNamespace(key=public_key, algorithm_name="RS256")

    monkeypatch.setattr(
        "lta.identity.PyJWKClient.get_signing_key_from_jwt", resolve_key
    )
    return private_key


def make_token(private_key, **overrides):
    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://project-ref.supabase.co/auth/v1",
        "aud": "authenticated",
        "sub": str(uuid4()),
        "role": "authenticated",
        "aal": "aal1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    claims.update(overrides)
    return jwt.encode(
        claims,
        private_key,
        algorithm="RS256",
        headers={"kid": "unit-test-key", "typ": "JWT"},
    )


def test_verifies_supabase_user_access_token(signing_material):
    verifier = SupabaseJWTVerifier("https://project-ref.supabase.co")
    token = make_token(signing_material)
    principal = verifier.verify(token)
    assert principal.user_id
    assert principal.assurance_level == "aal1"


def test_rejects_valid_claims_signed_by_wrong_private_key(signing_material):
    verifier = SupabaseJWTVerifier("https://project-ref.supabase.co")
    wrong_private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    token = make_token(wrong_private_key)
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(token)


def test_rejects_any_unprocessed_critical_header(signing_material):
    verifier = SupabaseJWTVerifier("https://project-ref.supabase.co")
    token = jwt.encode(
        {
            "iss": "https://project-ref.supabase.co/auth/v1",
            "aud": "authenticated",
            "sub": str(uuid4()),
            "role": "authenticated",
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=5)).timestamp()),
        },
        signing_material,
        algorithm="RS256",
        headers={"kid": "unit-test-key", "crit": ["x-policy"], "x-policy": True},
    )
    with pytest.raises(InvalidIdentityToken, match="critical"):
        verifier.verify(token)


@pytest.mark.parametrize("failure", [AttributeError("bad JWKS key"), ValueError("truncated JWKS")])
def test_normalizes_jwks_dependency_failures(signing_material, failure):
    class BrokenJWKSClient:
        def get_signing_key_from_jwt(self, token):
            raise failure

    verifier = SupabaseJWTVerifier(
        "https://project-ref.supabase.co",
        jwks_client=BrokenJWKSClient(),
    )
    with pytest.raises(InvalidIdentityToken, match="Signing key"):
        verifier.verify(make_token(signing_material))


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://attacker.example/auth/v1"},
        {"aud": "service_role"},
        {"role": "service_role"},
        {"exp": int((datetime.now(timezone.utc) - timedelta(minutes=1)).timestamp())},
        {"sub": "not-a-uuid"},
    ],
)
def test_rejects_invalid_identity_claims(signing_material, overrides):
    verifier = SupabaseJWTVerifier("https://project-ref.supabase.co")
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(make_token(signing_material, **overrides))


def test_rejects_hmac_algorithm(signing_material):
    verifier = SupabaseJWTVerifier("https://project-ref.supabase.co")
    token = jwt.encode(
        {"sub": str(uuid4())},
        "attacker-controlled-secret-with-at-least-32-bytes",
        algorithm="HS256",
        headers={"kid": "unit-test-key"},
    )
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(token)


@pytest.mark.parametrize(
    "url",
    [
        "http://project-ref.supabase.co",
        "https://user:password@project-ref.supabase.co",
        "https://project-ref.supabase.co?redirect=attacker",
        "https://project-ref.supabase.co#fragment",
    ],
)
def test_rejects_unsafe_supabase_urls(url):
    with pytest.raises(ValueError):
        SupabaseJWTVerifier(url)


def test_rejects_excessive_jwks_cache():
    with pytest.raises(ValueError):
        SupabaseJWTVerifier(
            "https://project-ref.supabase.co", jwks_cache_seconds=3600
        )


def test_require_aal2_rejects_aal1(signing_material):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal1"))
    with pytest.raises(InsufficientAssurance):
        require_aal2(principal)


def test_require_aal2_accepts_aal2(signing_material):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal2"))
    require_aal2(principal)


class FakeMembershipRepository:
    def __init__(self, membership):
        self.membership = membership

    async def get_membership(self, *, user_id, organization_id):
        return self.membership


def test_active_member_can_access_organization(signing_material):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal1"))
    organization_id = uuid4()
    membership = OrganizationMembership(
        organization_id=organization_id,
        user_id=principal.user_id,
        role="member",
        status="active",
        organization_status="active",
    )
    result = asyncio.run(
        authorize_organization(
            principal,
            organization_id,
            FakeMembershipRepository(membership),
        )
    )
    assert result == membership


@pytest.mark.parametrize(
    "membership_changes",
    [
        {"status": "suspended"},
        {"organization_status": "suspended"},
        {"role": "billing"},
    ],
)
def test_inactive_or_disallowed_membership_is_denied(
    signing_material, membership_changes
):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal2"))
    organization_id = uuid4()
    fields = {
        "organization_id": organization_id,
        "user_id": principal.user_id,
        "role": "member",
        "status": "active",
        "organization_status": "active",
    }
    fields.update(membership_changes)
    membership = OrganizationMembership(**fields)
    with pytest.raises(OrganizationAccessDenied):
        asyncio.run(
            authorize_organization(
                principal,
                organization_id,
                FakeMembershipRepository(membership),
                allowed_roles=frozenset({"owner", "admin", "member"}),
            )
        )


def test_admin_requires_aal2(signing_material):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal1"))
    organization_id = uuid4()
    membership = OrganizationMembership(
        organization_id=organization_id,
        user_id=principal.user_id,
        role="admin",
        status="active",
        organization_status="active",
    )
    with pytest.raises(InsufficientAssurance):
        asyncio.run(
            authorize_organization(
                principal,
                organization_id,
                FakeMembershipRepository(membership),
            )
        )


def test_membership_cannot_be_reassigned_to_another_user(signing_material):
    principal = SupabaseJWTVerifier(
        "https://project-ref.supabase.co"
    ).verify(make_token(signing_material, aal="aal2"))
    organization_id = uuid4()
    membership = OrganizationMembership(
        organization_id=organization_id,
        user_id=uuid4(),
        role="owner",
        status="active",
        organization_status="active",
    )
    with pytest.raises(OrganizationAccessDenied):
        asyncio.run(
            authorize_organization(
                principal,
                organization_id,
                FakeMembershipRepository(membership),
            )
        )


def test_invitation_token_is_random_and_stored_as_digest():
    token, digest = create_invitation_token()
    assert token
    assert token != digest
    assert digest == hash_invitation_token(token)
    assert verify_invitation_token(token, digest)
    assert not verify_invitation_token("wrong-token", digest)


def test_invitation_hash_is_not_exposed_as_raw_token():
    token = "example-high-entropy-token"
    assert hash_invitation_token(token) != token
    assert len(hash_invitation_token(token)) == 64

def test_invitation_verifier_rejects_malformed_values():
    assert not verify_invitation_token("", "not-a-digest")
    assert not verify_invitation_token("token", "z" * 64)
    assert not verify_invitation_token("x" * 513, "0" * 64)


class FakeHTTPResponse:
    def __init__(self, payload, status_error=None):
        self.payload = payload
        self.status_error = status_error

    def raise_for_status(self):
        if self.status_error:
            raise self.status_error

    def json(self):
        return self.payload


class FakeHTTPClient:
    def __init__(self, response):
        self.response = response
        self.calls = []

    async def get(self, url, *, headers, params, timeout):
        self.calls.append((url, headers, params, timeout))
        return self.response


def test_rest_membership_repository_uses_callers_jwt_and_rls():
    from lta.identity import SupabaseRESTMembershipRepository

    user_id = uuid4()
    organization_id = uuid4()
    http = FakeHTTPClient(
        FakeHTTPResponse(
            [
                {
                    "user_id": str(user_id),
                    "organization_id": str(organization_id),
                    "role": "member",
                    "status": "active",
                    "organizations": {"status": "active"},
                }
            ]
        )
    )
    repository = SupabaseRESTMembershipRepository(
        "https://project-ref.supabase.co",
        "sb_publishable_example",
        "user-access-token",
        http_client=http,
    )

    result = asyncio.run(
        repository.get_membership(user_id=user_id, organization_id=organization_id)
    )

    assert result.user_id == user_id
    assert result.organization_id == organization_id
    url, headers, params, timeout = http.calls[0]
    assert timeout == 5.0
    assert url.endswith("/rest/v1/organization_memberships")
    assert headers["apikey"] == "sb_publishable_example"
    assert headers["Authorization"] == "Bearer user-access-token"
    assert "service_role" not in headers["Authorization"]
    assert params["user_id"] == f"eq.{user_id}"
    assert params["organization_id"] == f"eq.{organization_id}"
    assert "organizations!inner(status)" in params["select"]


def test_rest_membership_repository_returns_none_for_no_membership():
    from lta.identity import SupabaseRESTMembershipRepository

    repository = SupabaseRESTMembershipRepository(
        "https://project-ref.supabase.co",
        "sb_publishable_example",
        "user-access-token",
        http_client=FakeHTTPClient(FakeHTTPResponse([])),
    )
    assert asyncio.run(
        repository.get_membership(user_id=uuid4(), organization_id=uuid4())
    ) is None


def test_rest_membership_repository_fails_closed_on_multiple_rows():
    from lta.identity import (
        MembershipLookupUnavailable,
        SupabaseRESTMembershipRepository,
    )

    user_id = uuid4()
    organization_id = uuid4()
    row = {
        "user_id": str(user_id),
        "organization_id": str(organization_id),
        "role": "member",
        "status": "active",
        "organizations": {"status": "active"},
    }
    repository = SupabaseRESTMembershipRepository(
        "https://project-ref.supabase.co",
        "sb_publishable_example",
        "user-access-token",
        http_client=FakeHTTPClient(FakeHTTPResponse([row, row])),
    )
    with pytest.raises(MembershipLookupUnavailable):
        asyncio.run(
            repository.get_membership(
                user_id=user_id, organization_id=organization_id
            )
        )


def test_rest_membership_repository_fails_closed_on_malformed_embedded_org():
    from lta.identity import (
        MembershipLookupUnavailable,
        SupabaseRESTMembershipRepository,
    )

    user_id = uuid4()
    organization_id = uuid4()
    row = {
        "user_id": str(user_id),
        "organization_id": str(organization_id),
        "role": "member",
        "status": "active",
        "organizations": [],
    }
    repository = SupabaseRESTMembershipRepository(
        "https://project-ref.supabase.co",
        "sb_publishable_example",
        "user-access-token",
        http_client=FakeHTTPClient(FakeHTTPResponse([row])),
    )
    with pytest.raises(MembershipLookupUnavailable):
        asyncio.run(
            repository.get_membership(
                user_id=user_id, organization_id=organization_id
            )
        )


def test_rest_membership_repository_requires_publishable_key_and_user_token():
    from lta.identity import SupabaseRESTMembershipRepository

    with pytest.raises(ValueError):
        SupabaseRESTMembershipRepository(
            "https://project-ref.supabase.co", "", "user-token"
        )
    with pytest.raises(ValueError):
        SupabaseRESTMembershipRepository(
            "https://project-ref.supabase.co", "sb_publishable_example", ""
        )

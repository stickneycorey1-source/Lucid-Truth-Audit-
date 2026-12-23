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
        "attacker-controlled-secret",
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

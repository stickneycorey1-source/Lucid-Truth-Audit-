from __future__ import annotations

import asyncio
import base64
import http.client
import io
import json
import logging
import urllib.error
import urllib.request
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import ClassVar, Self
from uuid import uuid4

import httpx
import jwt
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa
from jwt import PyJWKClient

from lta.identity import (
    MAX_JWKS_BYTES,
    InsufficientAssurance,
    InvalidIdentityToken,
    MembershipDataIntegrityError,
    MembershipLookupUnavailable,
    OrganizationAccessDenied,
    OrganizationMembership,
    Principal,
    SupabaseJWTVerifier,
    SupabaseRESTMembershipRepository,
    _BoundedPyJWKClient,
    authorize_organization,
    create_invitation_token,
    hash_invitation_token,
    normalize_supabase_url,
    require_aal2,
    require_timeout,
    verify_invitation_token,
)

PROJECT_URL = "https://project-ref.supabase.co"
ISSUER = f"{PROJECT_URL}/auth/v1"


def _b64url_json(payload: dict[str, object]) -> str:
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(encoded).rstrip(b"=").decode("ascii")


def _unsigned_compact_jwt(
    payload: dict[str, object], header: dict[str, object] | None = None
) -> str:
    hdr = header if header is not None else {"alg": "RS256", "typ": "JWT", "kid": "k1"}
    return f"{_b64url_json(hdr)}.{_b64url_json(payload)}.sig"


def _make_claims(**overrides: object) -> dict[str, object]:
    now = datetime.now(UTC)
    claims: dict[str, object] = {
        "iss": ISSUER,
        "aud": "authenticated",
        "sub": str(uuid4()),
        "role": "authenticated",
        "aal": "aal1",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=5)).timestamp()),
    }
    claims.update(overrides)
    return claims


def make_token(
    private_key: object,
    *,
    algorithm: str = "RS256",
    headers: dict[str, object] | None = None,
    **overrides: object,
) -> str:
    hdr = {"kid": "unit-test-key", "typ": "JWT"}
    if headers is not None:
        hdr = headers
    return jwt.encode(
        _make_claims(**overrides),
        private_key,  # type: ignore[arg-type]
        algorithm=algorithm,
        headers=hdr,
    )


def _assert_unchained_invalid_token(exc_info: pytest.ExceptionInfo[InvalidIdentityToken]) -> None:
    exc = exc_info.value
    assert exc.__cause__ is None
    assert exc.__suppress_context__ is True or exc.__context__ is None


@pytest.fixture
def signing_material(monkeypatch: pytest.MonkeyPatch) -> rsa.RSAPrivateKey:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    def resolve_key(self: object, bearer: str) -> object:
        return SimpleNamespace(key=public_key, algorithm_name="RS256")

    monkeypatch.setattr(
        "lta.identity.PyJWKClient.get_signing_key_from_jwt", resolve_key
    )
    return private_key


# ---------------------------------------------------------------------------
# 1. Timeout validation & verifier constructor validation
# ---------------------------------------------------------------------------


def test_require_timeout_accepts_valid_numbers() -> None:
    assert require_timeout(1) == 1.0
    assert require_timeout(0.1) == 0.1
    assert require_timeout(15.0) == 15.0
    assert require_timeout(120, maximum=None) == 120.0
    assert require_timeout(20, maximum=30) == 20.0


@pytest.mark.parametrize(
    "bad_value",
    [
        True,
        False,
        None,
        "5",
        0,
        -0.5,
        float("nan"),
        float("inf"),
        float("-inf"),
        15.01,
        10**400,
        -(10**400),
    ],
)
def test_require_timeout_rejects_invalid_values(bad_value: object) -> None:
    with pytest.raises(ValueError, match="timeout"):
        require_timeout(bad_value)


@pytest.mark.parametrize(
    "bad_max",
    [
        True,
        False,
        "15",
        0,
        -1.0,
        float("nan"),
        float("inf"),
        float("-inf"),
        10**400,
        -(10**400),
    ],
)
def test_require_timeout_rejects_invalid_maximum(bad_max: object) -> None:
    with pytest.raises(ValueError, match="maximum timeout"):
        require_timeout(1.0, maximum=bad_max)  # type: ignore[arg-type]


def test_verifier_rejects_unbounded_injected_jwks_clients() -> None:
    unbounded_pyjwk = PyJWKClient(
        f"{ISSUER}/.well-known/jwks.json",
        timeout=None,  # type: ignore[arg-type]
    )
    with pytest.raises(ValueError, match="timeout"):
        SupabaseJWTVerifier(PROJECT_URL, jwks_client=unbounded_pyjwk)

    class DuckJWKSClient:
        def __init__(self, timeout: object) -> None:
            self.timeout = timeout

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            raise AssertionError("should not be called")

    for bad_timeout in (None, float("inf"), 0, True, 10**400):
        with pytest.raises(ValueError, match="timeout"):
            SupabaseJWTVerifier(
                PROJECT_URL,
                jwks_client=DuckJWKSClient(bad_timeout),  # type: ignore[arg-type]
            )


@pytest.mark.parametrize(
    "kwargs",
    [
        {"jwks_cache_seconds": 0},
        {"jwks_cache_seconds": 3600},
        {"jwks_cache_seconds": True},
        {"jwks_timeout_seconds": 0},
        {"jwks_timeout_seconds": float("nan")},
        {"jwks_timeout_seconds": 10**400},
        {"jwks_min_refresh_seconds": -0.1},
        {"jwks_min_refresh_seconds": True},
        {"jwks_min_refresh_seconds": float("inf")},
        {"jwks_min_refresh_seconds": 10**400},
        {"jwks_min_refresh_seconds": 301},
        {"leeway_seconds": -1},
        {"leeway_seconds": 61},
        {"leeway_seconds": True},
        {"audience": ""},
        {"audience": "   "},
    ],
)
def test_verifier_rejects_invalid_configuration(kwargs: dict[str, object]) -> None:
    with pytest.raises(ValueError):
        SupabaseJWTVerifier(PROJECT_URL, **kwargs)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 2. SUPABASE_URL normalization & parser-differential hardening
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw_url",
    [
        "http://project-ref.supabase.co",
        "https://" + "u" + ":" + "p" + "@project-ref.supabase.co",
        "https://" + "@project-ref.supabase.co",
        "https://" + ":@" + "project-ref.supabase.co",
        "https://:443",
        "https://project-ref.supabase.co:abc",
        "https://project-ref.supabase.co\r\nX-Injected: 1",
        "https://project-ref.supabase.co\t.evil.example",
        "https://project-ref.supabase.co/extra/path",
        "https://project-ref.supabase.co///",
        "https://project-ref.supabase.co?redirect=attacker",
        "https://project-ref.supabase.co#fragment",
        "https://project-ref.supabase.co evil.example",
        "",
        "   ",
    ],
)
def test_rejects_unsafe_supabase_urls(raw_url: str) -> None:
    with pytest.raises(ValueError, match="SUPABASE_URL"):
        normalize_supabase_url(raw_url)
    with pytest.raises(ValueError, match="SUPABASE_URL"):
        SupabaseJWTVerifier(raw_url)
    with pytest.raises(ValueError, match="SUPABASE_URL"):
        SupabaseRESTMembershipRepository(
            raw_url, "sb_publishable_example", "user-access-token"
        )


def test_normalize_supabase_url_canonicalizes_scheme_host_and_port() -> None:
    assert (
        normalize_supabase_url("  HTTPS://PROJECT-REF.SUPABASE.CO/  ")
        == PROJECT_URL
    )
    assert (
        normalize_supabase_url("https://PROJECT-REF.SUPABASE.CO:8443")
        == "https://project-ref.supabase.co:8443"
    )
    assert normalize_supabase_url("https://[::1]:8443/") == "https://[::1]:8443"
    verifier = SupabaseJWTVerifier("HTTPS://PROJECT-REF.SUPABASE.CO/")
    assert verifier.issuer == ISSUER
    with pytest.raises(ValueError, match="SUPABASE_URL"):
        normalize_supabase_url(123)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 3. Header validation: crit, key-injection headers, alg, typ, kid
# ---------------------------------------------------------------------------


def test_verifies_supabase_user_access_token(
    signing_material: rsa.RSAPrivateKey,
) -> None:
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    sid = uuid4()
    jwt_str = make_token(signing_material, session_id=str(sid))
    principal = verifier.verify(jwt_str)
    assert principal.user_id
    assert principal.assurance_level == "aal1"
    assert principal.session_id == sid


@pytest.mark.parametrize(
    "crit_value",
    [
        ["exp"],
        ["b64"],
        ["custom-ext"],
        [],
        None,
        "exp",
        "",
        123,
        {"a": 1},
        True,
    ],
)
def test_rejects_crit_header_before_key_lookup(crit_value: object) -> None:
    called = False

    class NeverCalledClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            nonlocal called
            called = True
            raise AssertionError("JWKS lookup must not run for crit header")

    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=NeverCalledClient(),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(),
        header={"alg": "ES256", "typ": "JWT", "kid": "k1", "crit": crit_value},
    )
    with pytest.raises(
        InvalidIdentityToken, match="critical|Unable to verify token"
    ) as exc_info:
        verifier.verify(forged)
    assert not called
    _assert_unchained_invalid_token(exc_info)


@pytest.mark.parametrize("crit_value", [["exp"], [], None, "exp"])
def test_explicit_crit_guard_fires_when_parser_permits_crit(
    monkeypatch: pytest.MonkeyPatch, crit_value: object
) -> None:
    called = False

    class NeverCalledClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            nonlocal called
            called = True
            raise AssertionError("JWKS lookup must not run for crit header")

    monkeypatch.setattr(
        jwt,
        "get_unverified_header",
        lambda bearer: {"alg": "ES256", "typ": "JWT", "kid": "k1", "crit": crit_value},
    )
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=NeverCalledClient(),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": "ES256", "typ": "JWT", "kid": "k1"}
    )
    with pytest.raises(InvalidIdentityToken, match="Unsupported critical header") as exc_info:
        verifier.verify(forged)
    assert not called
    _assert_unchained_invalid_token(exc_info)


@pytest.mark.parametrize("forbidden_header", ["jku", "jwk", "x5u", "x5c"])
def test_rejects_embedded_or_remote_key_headers_before_lookup(
    forbidden_header: str,
) -> None:
    class NeverCalledClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            raise AssertionError("JWKS lookup must not run")

    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=NeverCalledClient(),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(),
        header={
            "alg": "ES256",
            "typ": "JWT",
            "kid": "k1",
            forbidden_header: "https://attacker.example/jwks.json",
        },
    )
    with pytest.raises(InvalidIdentityToken, match="key header") as exc_info:
        verifier.verify(forged)
    _assert_unchained_invalid_token(exc_info)


@pytest.mark.parametrize("bad_alg", ["HS256", "none", "NONE", [], {}, None, 123])
def test_rejects_unsupported_or_non_string_alg(
    signing_material: rsa.RSAPrivateKey, bad_alg: object
) -> None:
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    if bad_alg == "HS256":
        forged = jwt.encode(
            {"sub": str(uuid4())},
            "attacker-controlled-secret-with-at-least-32-bytes",
            algorithm="HS256",
            headers={"kid": "unit-test-key"},
        )
    else:
        forged = _unsigned_compact_jwt(
            _make_claims(),
            header={"alg": bad_alg, "typ": "JWT", "kid": "unit-test-key"},
        )
    with pytest.raises(InvalidIdentityToken) as exc_info:
        verifier.verify(forged)
    _assert_unchained_invalid_token(exc_info)


@pytest.mark.parametrize(
    "bad_kid",
    [None, "", "   ", " padded", "padded ", "bad\nkid", "a" * 129, 123, []],
)
def test_rejects_invalid_kid_headers(bad_kid: object) -> None:
    class NeverCalledClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            raise AssertionError("JWKS lookup must not run")

    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=NeverCalledClient(),  # type: ignore[arg-type]
    )
    header: dict[str, object] = {"alg": "RS256", "typ": "JWT"}
    if bad_kid is not None:
        header["kid"] = bad_kid
    forged = _unsigned_compact_jwt(_make_claims(), header=header)
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(forged)


def test_rejects_invalid_token_wrapper_and_typ(
    signing_material: rsa.RSAPrivateKey,
) -> None:
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    for bad in ("", "a" * 16_385, "abc\ndef", "abc def", 123):
        with pytest.raises(InvalidIdentityToken):
            verifier.verify(bad)  # type: ignore[arg-type]
    bad_typ = make_token(
        signing_material, headers={"kid": "unit-test-key", "typ": "at+jwt"}
    )
    with pytest.raises(InvalidIdentityToken, match="type"):
        verifier.verify(bad_typ)


# ---------------------------------------------------------------------------
# 4. Algorithm, EC curve, RSA key-size, and EdDSA binding
# ---------------------------------------------------------------------------


def _client_returning(public_key: object, algorithm_name: object) -> object:
    class StaticClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            return SimpleNamespace(key=public_key, algorithm_name=algorithm_name)

    return StaticClient()


def test_rejects_missing_key_algorithm_name_without_fallback() -> None:
    private_key = ec.generate_private_key(ec.SECP256R1())
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(private_key.public_key(), None),  # type: ignore[arg-type]
    )
    jwt_str = make_token(private_key, algorithm="ES256")
    with pytest.raises(InvalidIdentityToken, match="algorithm mismatch"):
        verifier.verify(jwt_str)


@pytest.mark.parametrize(
    ("alg", "curve"),
    [
        ("ES256", ec.SECP256R1()),
        ("ES384", ec.SECP384R1()),
        ("ES512", ec.SECP521R1()),
    ],
)
def test_accepts_matching_ec_algorithm_and_curve(
    alg: str, curve: ec.EllipticCurve
) -> None:
    private_key = ec.generate_private_key(curve)
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(private_key.public_key(), alg),  # type: ignore[arg-type]
    )
    principal = verifier.verify(make_token(private_key, algorithm=alg))
    assert principal.user_id


@pytest.mark.parametrize(
    ("alg", "wrong_curve"),
    [
        ("ES256", ec.SECP384R1()),
        ("ES256", ec.SECP521R1()),
        ("ES256", ec.SECP256K1()),
        ("ES384", ec.SECP256R1()),
        ("ES384", ec.SECP521R1()),
        ("ES384", ec.SECP256K1()),
        ("ES512", ec.SECP256R1()),
        ("ES512", ec.SECP384R1()),
    ],
)
def test_rejects_mismatched_ec_curve(alg: str, wrong_curve: ec.EllipticCurve) -> None:
    wrong_key = ec.generate_private_key(wrong_curve)
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(wrong_key.public_key(), alg),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": alg, "typ": "JWT", "kid": "unit-test-key"}
    )
    with pytest.raises(InvalidIdentityToken, match="curve mismatch") as exc_info:
        verifier.verify(forged)
    _assert_unchained_invalid_token(exc_info)


@pytest.mark.parametrize("alg", ["RS256", "RS384", "RS512"])
def test_rsa_requires_at_least_2048_bits(alg: str) -> None:
    strong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(strong_key.public_key(), alg),  # type: ignore[arg-type]
    )
    assert verifier.verify(make_token(strong_key, algorithm=alg)).user_id

    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    weak_verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(weak_key.public_key(), alg),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": alg, "typ": "JWT", "kid": "unit-test-key"}
    )
    with pytest.raises(InvalidIdentityToken, match="strength mismatch"):
        weak_verifier.verify(forged)

    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(ec_key.public_key(), alg),  # type: ignore[arg-type]
    )
    with pytest.raises(InvalidIdentityToken, match="type or strength mismatch"):
        ec_verifier.verify(forged)


def test_eddsa_accepts_ed25519_and_ed448_and_rejects_other_types() -> None:
    for private_key in (
        ed25519.Ed25519PrivateKey.generate(),
        ed448.Ed448PrivateKey.generate(),
    ):
        verifier = SupabaseJWTVerifier(
            PROJECT_URL,
            jwks_client=_client_returning(private_key.public_key(), "EdDSA"),  # type: ignore[arg-type]
        )
        assert verifier.verify(make_token(private_key, algorithm="EdDSA")).user_id

    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrong_verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(rsa_key.public_key(), "EdDSA"),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": "EdDSA", "typ": "JWT", "kid": "unit-test-key"}
    )
    with pytest.raises(InvalidIdentityToken, match="type mismatch"):
        wrong_verifier.verify(forged)


# ---------------------------------------------------------------------------
# 5. JWKS cooldown, key rotation, redirect refusal, size cap & error boundary
# ---------------------------------------------------------------------------


def _make_jwk_dict(private_key: ec.EllipticCurvePrivateKey, kid: str) -> dict[str, object]:
    jwk_obj = json.loads(jwt.algorithms.ECAlgorithm.to_jwk(private_key.public_key()))
    jwk_obj["kid"] = kid
    jwk_obj["alg"] = "ES256"
    jwk_obj["use"] = "sig"
    return jwk_obj


def test_bounded_jwks_client_cooldown_and_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    old_key = ec.generate_private_key(ec.SECP256R1())
    new_key = ec.generate_private_key(ec.SECP256R1())
    clock = [100.0]
    fetch_count = [0]
    served_keys: list[dict[str, object]] = [_make_jwk_dict(old_key, "old-key")]

    class FakeResponse:
        headers: ClassVar[dict[str, str]] = {}

        def __init__(self, body: bytes) -> None:
            self._buf = io.BytesIO(body)

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class FakeOpener:
        def open(self, request: object, timeout: float = 0.0) -> FakeResponse:
            fetch_count[0] += 1
            return FakeResponse(json.dumps({"keys": served_keys}).encode("utf-8"))

    monkeypatch.setattr("lta.identity.time.monotonic", lambda: clock[0])
    monkeypatch.setattr(
        "lta.identity.urllib.request.build_opener",
        lambda *handlers: FakeOpener(),
    )

    client = _BoundedPyJWKClient(
        f"{ISSUER}/.well-known/jwks.json",
        cache_jwk_set=True,
        lifespan=300,
        timeout=5.0,
        min_refresh_seconds=10.0,
    )
    verifier = SupabaseJWTVerifier(PROJECT_URL, jwks_client=client)

    old_jwt = make_token(
        old_key, algorithm="ES256", headers={"kid": "old-key", "typ": "JWT"}
    )
    assert verifier.verify(old_jwt).user_id
    assert fetch_count[0] == 1

    # Burst of unknown kids inside cooldown must not trigger extra JWKS fetches.
    for i in range(10):
        forged = _unsigned_compact_jwt(
            _make_claims(),
            header={"alg": "ES256", "typ": "JWT", "kid": f"unknown-{i}"},
        )
        with pytest.raises(InvalidIdentityToken):
            verifier.verify(forged)
    assert fetch_count[0] == 1

    # Rotate keys after cooldown elapses; verifier refreshes once and accepts new key.
    served_keys[:] = [_make_jwk_dict(old_key, "old-key"), _make_jwk_dict(new_key, "new-key")]
    clock[0] += 11.0
    new_jwt = make_token(
        new_key, algorithm="ES256", headers={"kid": "new-key", "typ": "JWT"}
    )
    assert verifier.verify(new_jwt).user_id
    assert fetch_count[0] == 2


def test_bounded_jwks_client_refuses_redirects_and_oversized_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured_handlers: list[object] = []

    class CapturingOpener:
        def __init__(self, response: object) -> None:
            self._response = response

        def open(self, request: object, timeout: float = 0.0) -> object:
            return self._response

    class BigHeaderResponse:
        headers: ClassVar[dict[str, str]] = {"Content-Length": str(MAX_JWKS_BYTES + 1)}

        def read(self, size: int = -1) -> bytes:
            return b""

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def make_header_opener(*handlers: object) -> CapturingOpener:
        captured_handlers[:] = list(handlers)
        return CapturingOpener(BigHeaderResponse())

    monkeypatch.setattr("lta.identity.urllib.request.build_opener", make_header_opener)
    client = _BoundedPyJWKClient(f"{ISSUER}/.well-known/jwks.json", timeout=5.0)
    with pytest.raises(ValueError, match="maximum size"):
        client.fetch_data()

    # Verify redirect handler refuses 302 redirects directly.
    redirect_handler = next(
        h for h in captured_handlers if isinstance(h, urllib.request.HTTPRedirectHandler)
    )
    req = urllib.request.Request(f"{ISSUER}/.well-known/jwks.json")
    with pytest.raises(urllib.error.HTTPError, match="redirect refused"):
        redirect_handler.redirect_request(
            req, io.BytesIO(), 302, "Found", {}, "https://attacker.example/jwks.json"
        )

    # Oversized streamed body without Content-Length is also rejected.
    class BigStreamResponse:
        headers: ClassVar[dict[str, str]] = {}

        def __init__(self) -> None:
            self._buf = io.BytesIO(b"{" + b"a" * (MAX_JWKS_BYTES + 100))

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(
        "lta.identity.urllib.request.build_opener",
        lambda *handlers: CapturingOpener(BigStreamResponse()),
    )
    with pytest.raises(ValueError, match="maximum size"):
        client.fetch_data()

    # Non-object JSON body is rejected.
    class ListResponse:
        headers: ClassVar[dict[str, str]] = {}

        def __init__(self) -> None:
            self._buf = io.BytesIO(b"[]")

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    monkeypatch.setattr(
        "lta.identity.urllib.request.build_opener",
        lambda *handlers: CapturingOpener(ListResponse()),
    )
    with pytest.raises(jwt.PyJWKClientError, match="JSON object"):
        client.fetch_data()


@pytest.mark.parametrize(
    "failure",
    [
        http.client.IncompleteRead(b'{"keys":'),
        http.client.BadStatusLine("garbage-secret-detail"),
        urllib.error.URLError("dns-failure-secret"),
        jwt.PyJWKClientError("jwks-internal-detail"),
        AttributeError("'NoneType' object has no attribute 'get'"),
        KeyError("kty"),
        TypeError("bad jwk type"),
        ValueError("invalid json"),
        OSError("socket reset"),
        TimeoutError("timed out"),
        RecursionError("deeply nested"),
        OverflowError("int too large"),
        UnsupportedAlgorithm("unsupported curve"),
    ],
)
def test_jwks_failures_normalize_without_chaining_or_leaking(
    failure: Exception,
) -> None:
    class FailingClient:
        timeout = 5.0

        def get_signing_key_from_jwt(self, bearer: str) -> object:
            raise failure

    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=FailingClient(),  # type: ignore[arg-type]
    )
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": "RS256", "typ": "JWT", "kid": "k1"}
    )
    with pytest.raises(InvalidIdentityToken) as exc_info:
        verifier.verify(forged)
    _assert_unchained_invalid_token(exc_info)
    assert str(exc_info.value) == "Unable to verify token"
    assert forged not in str(exc_info.value)


def test_wrong_key_signature_normalizes_without_chaining() -> None:
    issuer_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    verifier = SupabaseJWTVerifier(
        PROJECT_URL,
        jwks_client=_client_returning(other_key.public_key(), "RS256"),  # type: ignore[arg-type]
    )
    jwt_str = make_token(issuer_key, algorithm="RS256")
    with pytest.raises(InvalidIdentityToken) as exc_info:
        verifier.verify(jwt_str)
    _assert_unchained_invalid_token(exc_info)


# ---------------------------------------------------------------------------
# 6. Claims validation & anonymous session rejection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "overrides",
    [
        {"iss": "https://attacker.example/auth/v1"},
        {"aud": "service_role"},
        {"role": "service_role"},
        {"role": "anon"},
        {"is_anonymous": True},
        {"is_anonymous": "false"},
        {"is_anonymous": 1},
        {"exp": int((datetime.now(UTC) - timedelta(minutes=1)).timestamp())},
        {"iat": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp())},
        {"nbf": int((datetime.now(UTC) + timedelta(minutes=5)).timestamp())},
        {"exp": True},
        {"iat": True},
        {"nbf": False},
        {"sub": "not-a-uuid"},
        {"sub": ""},
        {"sub": f" {uuid4()} "},
        {"sub": 10**31},
        {"session_id": ""},
        {"session_id": []},
        {"session_id": False},
        {"session_id": 0},
        {"session_id": 10**31},
        {"session_id": "not-a-uuid"},
        {"aal": ""},
        {"aal": "aal3"},
        {"aal": " aal2 "},
        {"aal": 123},
    ],
)
def test_rejects_invalid_identity_claims(
    signing_material: rsa.RSAPrivateKey, overrides: dict[str, object]
) -> None:
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    jwt_str = make_token(signing_material, **overrides)
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(jwt_str)


def test_rejects_missing_role_claim(signing_material: rsa.RSAPrivateKey) -> None:
    claims = _make_claims()
    claims.pop("role")
    jwt_str = jwt.encode(
        claims,
        signing_material,
        algorithm="RS256",
        headers={"kid": "unit-test-key", "typ": "JWT"},
    )
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    with pytest.raises(InvalidIdentityToken):
        verifier.verify(jwt_str)


def test_accepts_explicit_non_anonymous_session(
    signing_material: rsa.RSAPrivateKey,
) -> None:
    verifier = SupabaseJWTVerifier(PROJECT_URL)
    jwt_str = make_token(signing_material, is_anonymous=False, aal=None)
    principal = verifier.verify(jwt_str)
    assert principal.user_id
    assert principal.assurance_level is None
    assert principal.session_id is None


# ---------------------------------------------------------------------------
# 7. MFA, organization authorization, and invitations
# ---------------------------------------------------------------------------


def test_require_aal2_rejects_aal1(signing_material: rsa.RSAPrivateKey) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal1")
    )
    with pytest.raises(InsufficientAssurance):
        require_aal2(principal)


def test_require_aal2_accepts_aal2(signing_material: rsa.RSAPrivateKey) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal2")
    )
    require_aal2(principal)


class FakeMembershipRepository:
    def __init__(self, membership: OrganizationMembership | None) -> None:
        self.membership = membership

    async def get_membership(
        self, *, user_id: object, organization_id: object
    ) -> OrganizationMembership | None:
        return self.membership


def test_active_member_can_access_organization(
    signing_material: rsa.RSAPrivateKey,
) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal1")
    )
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
    signing_material: rsa.RSAPrivateKey, membership_changes: dict[str, str]
) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal2")
    )
    organization_id = uuid4()
    fields: dict[str, object] = {
        "organization_id": organization_id,
        "user_id": principal.user_id,
        "role": "member",
        "status": "active",
        "organization_status": "active",
    }
    fields.update(membership_changes)
    membership = OrganizationMembership(**fields)  # type: ignore[arg-type]
    with pytest.raises(OrganizationAccessDenied):
        asyncio.run(
            authorize_organization(
                principal,
                organization_id,
                FakeMembershipRepository(membership),
                allowed_roles=frozenset({"owner", "admin", "member"}),
            )
        )


def test_admin_requires_aal2(signing_material: rsa.RSAPrivateKey) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal1")
    )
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


def test_membership_cannot_be_reassigned_to_another_user(
    signing_material: rsa.RSAPrivateKey,
) -> None:
    principal = SupabaseJWTVerifier(PROJECT_URL).verify(
        make_token(signing_material, aal="aal2")
    )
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


def test_authorize_organization_validates_types_and_roles() -> None:
    principal = Principal(user_id=uuid4(), assurance_level="aal2", session_id=None)
    repo = FakeMembershipRepository(None)
    with pytest.raises(TypeError):
        asyncio.run(
            authorize_organization(
                principal,
                "not-a-uuid",  # type: ignore[arg-type]
                repo,
            )
        )
    with pytest.raises(ValueError, match="allowed_roles"):
        asyncio.run(
            authorize_organization(
                principal,
                uuid4(),
                repo,
                allowed_roles=frozenset({"superadmin"}),
            )
        )


def test_invitation_token_is_random_and_stored_as_digest() -> None:
    raw_invite, digest = create_invitation_token()
    assert raw_invite
    assert raw_invite != digest
    assert digest == hash_invitation_token(raw_invite)
    assert verify_invitation_token(raw_invite, digest)
    assert not verify_invitation_token("wrong-value", digest)


def test_invitation_hash_is_not_exposed_as_raw_token() -> None:
    sample_value = "example-high-entropy-value"
    assert hash_invitation_token(sample_value) != sample_value
    assert len(hash_invitation_token(sample_value)) == 64


def test_invitation_verifier_rejects_malformed_values() -> None:
    assert not verify_invitation_token("", "not-a-digest")
    assert not verify_invitation_token("sample-value", "z" * 64)
    assert not verify_invitation_token("x" * 513, "0" * 64)


# ---------------------------------------------------------------------------
# 8. REST membership repository: RLS, credentials, deadlines & cancellation
# ---------------------------------------------------------------------------


class FakeHTTPResponse:
    def __init__(self, payload: object, status_error: Exception | None = None) -> None:
        self.payload = payload
        self.status_error = status_error

    def raise_for_status(self) -> None:
        if self.status_error is not None:
            raise self.status_error

    def json(self) -> object:
        return self.payload


class FakeHTTPClient:
    def __init__(
        self,
        response: object,
        *,
        delay_seconds: float = 0.0,
        error: Exception | None = None,
        follow_redirects: bool = False,
    ) -> None:
        self.response = response
        self.delay_seconds = delay_seconds
        self.error = error
        self.follow_redirects = follow_redirects
        self.calls: list[tuple[str, dict[str, str], dict[str, str], float | None]] = []

    async def get(
        self,
        url: str,
        *,
        headers: dict[str, str],
        params: dict[str, str],
        timeout: float | None = None,
    ) -> object:
        self.calls.append((url, headers, params, timeout))
        if self.delay_seconds > 0:
            await asyncio.sleep(self.delay_seconds)
        if self.error is not None:
            raise self.error
        return self.response


def test_rest_membership_repository_uses_callers_jwt_and_passes_timeout() -> None:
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
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        timeout_seconds=2.5,
        http_client=http,
    )

    result = asyncio.run(
        repository.get_membership(user_id=user_id, organization_id=organization_id)
    )

    assert result is not None
    assert result.user_id == user_id
    assert result.organization_id == organization_id
    url, headers, params, timeout = http.calls[0]
    assert url == f"{PROJECT_URL}/rest/v1/organization_memberships"
    assert headers["apikey"] == "sb_publishable_example"
    assert headers["Authorization"] == "Bearer user-access-value"
    assert "service_role" not in headers["Authorization"]
    assert params["user_id"] == f"eq.{user_id}"
    assert params["organization_id"] == f"eq.{organization_id}"
    assert "organizations!inner(status)" in params["select"]
    assert timeout == 2.5


def test_rest_membership_repository_returns_none_for_no_membership() -> None:
    repository = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        http_client=FakeHTTPClient(FakeHTTPResponse([])),
    )
    assert (
        asyncio.run(
            repository.get_membership(user_id=uuid4(), organization_id=uuid4())
        )
        is None
    )


def test_rest_membership_repository_enforces_hard_deadline_and_normalizes_errors() -> None:
    slow_client = FakeHTTPClient(FakeHTTPResponse([]), delay_seconds=1.0)
    slow_repo = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        timeout_seconds=0.05,
        http_client=slow_client,
    )
    with pytest.raises(MembershipLookupUnavailable) as slow_exc:
        asyncio.run(
            slow_repo.get_membership(user_id=uuid4(), organization_id=uuid4())
        )
    assert slow_exc.value.__cause__ is None

    timeout_client = FakeHTTPClient(
        FakeHTTPResponse([]),
        error=httpx.ReadTimeout("upstream timed out"),
    )
    timeout_repo = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        http_client=timeout_client,
    )
    with pytest.raises(MembershipLookupUnavailable) as timeout_exc:
        asyncio.run(
            timeout_repo.get_membership(user_id=uuid4(), organization_id=uuid4())
        )
    assert timeout_exc.value.__cause__ is None


def test_rest_membership_repository_propagates_cancellation() -> None:
    started = asyncio.Event()

    class BlockingClient:
        follow_redirects = False

        async def get(
            self,
            url: str,
            *,
            headers: dict[str, str],
            params: dict[str, str],
            timeout: float | None = None,
        ) -> object:
            started.set()
            await asyncio.sleep(10.0)
            return FakeHTTPResponse([])

    user_id = uuid4()
    organization_id = uuid4()
    principal = Principal(user_id=user_id, assurance_level="aal2", session_id=None)
    repo = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        timeout_seconds=5.0,
        http_client=BlockingClient(),
    )

    async def run_and_cancel() -> None:
        task = asyncio.create_task(
            authorize_organization(principal, organization_id, repo)
        )
        await started.wait()
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run_and_cancel())


def test_rest_membership_repository_normalizes_internal_client_init_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def failing_client(*args: object, **kwargs: object) -> object:
        raise OSError("bad SSL_CERT_FILE path")

    monkeypatch.setattr(httpx, "AsyncClient", failing_client)
    repo = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
    )
    with pytest.raises(MembershipLookupUnavailable) as exc_info:
        asyncio.run(repo.get_membership(user_id=uuid4(), organization_id=uuid4()))
    assert exc_info.value.__cause__ is None


def test_rest_membership_repository_rejects_redirecting_and_invalid_credentials(
    caplog: pytest.LogCaptureFixture,
) -> None:
    service_role_jwt = _unsigned_compact_jwt({"role": "service_role"})
    anon_jwt = _unsigned_compact_jwt({"role": "anon"})
    user_id = uuid4()
    user_jwt = _unsigned_compact_jwt({"role": "authenticated", "sub": str(user_id)})
    anon_user_jwt = _unsigned_compact_jwt(
        {"role": "authenticated", "sub": str(user_id), "is_anonymous": True}
    )

    # Reject secret/service-role/user/malformed-compact credentials as publishable key.
    for bad_pub in (
        "",
        "sb_secret_live_example",
        service_role_jwt,
        user_jwt,
        "a.b.c",
        "sb_publishable_bad\tkey",
        "sb_publishable_bad key",
    ):
        with pytest.raises(ValueError):
            SupabaseRESTMembershipRepository(PROJECT_URL, bad_pub, "user-access-value")

    # Legacy anon JWT is allowed as publishable key.
    assert SupabaseRESTMembershipRepository(PROJECT_URL, anon_jwt, user_jwt)

    # Reject secret/publishable/anon/anonymous/malformed credentials as access token.
    for bad_access in (
        "",
        "sb_secret_live_example",
        "sb_publishable_example",
        service_role_jwt,
        anon_jwt,
        anon_user_jwt,
        _unsigned_compact_jwt({"role": "authenticated"}),
        _unsigned_compact_jwt({"role": "authenticated", "sub": "not-a-uuid"}),
        "a.b.c",
        "bad\tvalue",
    ):
        with pytest.raises(ValueError):
            SupabaseRESTMembershipRepository(
                PROJECT_URL, "sb_publishable_example", bad_access
            )

    # Reject access token identical to publishable key.
    with pytest.raises(ValueError):
        SupabaseRESTMembershipRepository(
            PROJECT_URL, "shared-key-value", "shared-key-value"
        )

    # Reject injected client with follow_redirects=True.
    with pytest.raises(ValueError, match="redirects"):
        SupabaseRESTMembershipRepository(
            PROJECT_URL,
            "sb_publishable_example",
            "user-access-value",
            http_client=FakeHTTPClient(FakeHTTPResponse([]), follow_redirects=True),
        )

    # Reject expected_user_id mismatch with JWT sub.
    with pytest.raises(ValueError, match="expected_user_id"):
        SupabaseRESTMembershipRepository(
            PROJECT_URL,
            "sb_publishable_example",
            user_jwt,
            expected_user_id=uuid4(),
        )

    # Reject non-UUID args and mismatched user_id against JWT sub before HTTP call.
    spy = FakeHTTPClient(FakeHTTPResponse([]))
    bound_repo = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        user_jwt,
        http_client=spy,
    )
    with pytest.raises(TypeError):
        asyncio.run(
            bound_repo.get_membership(
                user_id="not-a-uuid",  # type: ignore[arg-type]
                organization_id=uuid4(),
            )
        )
    with (
        caplog.at_level(logging.ERROR, logger="lta.identity"),
        pytest.raises(MembershipDataIntegrityError),
    ):
        asyncio.run(
            bound_repo.get_membership(user_id=uuid4(), organization_id=uuid4())
        )
    assert any(
        record.levelno == logging.ERROR
        and "principal or tenant identifier mismatch" in record.getMessage()
        and user_jwt not in record.getMessage()
        for record in caplog.records
    )
    assert spy.calls == []


@pytest.mark.parametrize(
    "payload",
    [
        [{"user_id": "other", "organization_id": "y", "role": "member", "status": "active", "organizations": {"status": "active"}}],
        [{"user_id": "x", "organization_id": "other", "role": "member", "status": "active", "organizations": {"status": "active"}}],
        [{"user_id": 123, "organization_id": "y", "role": "member", "status": "active", "organizations": {"status": "active"}}],
        [{"user_id": "x", "organization_id": "y", "role": 123, "status": "active", "organizations": {"status": "active"}}],
        [{"user_id": "x", "organization_id": "y", "role": "member", "status": "active", "organizations": []}],
        [{"user_id": "x", "organization_id": "y", "role": "member", "status": "active", "organizations": [{"status": "active"}, {"status": "active"}]}],
        ["not-a-dict"],
        {"not": "a-list"},
    ],
)
def test_rest_membership_repository_fails_closed_on_malformed_rows(
    payload: object, caplog: pytest.LogCaptureFixture
) -> None:
    user_id = uuid4()
    organization_id = uuid4()
    expects_integrity_error = False
    if isinstance(payload, list) and payload and isinstance(payload[0], dict):
        row = dict(payload[0])
        if row.get("user_id") == "x":
            row["user_id"] = str(user_id)
        elif row.get("user_id") == "other":
            row["user_id"] = str(uuid4())
            expects_integrity_error = True
        if row.get("organization_id") == "y":
            row["organization_id"] = str(organization_id)
        elif row.get("organization_id") == "other":
            row["organization_id"] = str(uuid4())
            expects_integrity_error = True
        payload = [row]

    repository = SupabaseRESTMembershipRepository(
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        http_client=FakeHTTPClient(FakeHTTPResponse(payload)),
    )
    with caplog.at_level(logging.ERROR, logger="lta.identity"):
        if expects_integrity_error:
            with pytest.raises(MembershipDataIntegrityError) as exc_info:
                asyncio.run(
                    repository.get_membership(
                        user_id=user_id, organization_id=organization_id
                    )
                )
            assert any(
                record.levelno == logging.ERROR
                and "principal or tenant identifier mismatch" in record.getMessage()
                and "user-access-value" not in record.getMessage()
                and "sb_publishable_example" not in record.getMessage()
                for record in caplog.records
            )
        else:
            with pytest.raises(MembershipLookupUnavailable) as exc_info:
                asyncio.run(
                    repository.get_membership(
                        user_id=user_id, organization_id=organization_id
                    )
                )
    assert exc_info.value.__cause__ is None


def test_bounded_jwks_client_null_key_and_deadline_normalize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class NullKeyResponse:
        headers: ClassVar[dict[str, str]] = {}

        def __init__(self) -> None:
            self._buf = io.BytesIO(b'{"keys": [null]}')

        def read(self, size: int = -1) -> bytes:
            return self._buf.read(size)

        def __enter__(self) -> Self:
            return self

        def __exit__(self, *args: object) -> None:
            return None

    class StaticOpener:
        def __init__(self, response: object) -> None:
            self._response = response

        def open(self, request: object, timeout: float = 0.0) -> object:
            return self._response

    monkeypatch.setattr(
        "lta.identity.urllib.request.build_opener",
        lambda *handlers: StaticOpener(NullKeyResponse()),
    )
    client = _BoundedPyJWKClient(
        f"{ISSUER}/.well-known/jwks.json",
        cache_jwk_set=True,
        lifespan=300,
        timeout=5.0,
    )
    verifier = SupabaseJWTVerifier(PROJECT_URL, jwks_client=client)
    forged = _unsigned_compact_jwt(
        _make_claims(), header={"alg": "RS256", "typ": "JWT", "kid": "k1"}
    )
    with pytest.raises(InvalidIdentityToken, match="Unable to verify token") as exc_info:
        verifier.verify(forged)
    _assert_unchained_invalid_token(exc_info)

    # Also cover wall-clock deadline expiration during chunked read.
    clock_ticks = iter([10.0, 20.0])
    monkeypatch.setattr("lta.identity.time.monotonic", lambda: next(clock_ticks))
    with pytest.raises(TimeoutError, match="deadline"):
        client.fetch_data()


def test_rest_membership_repository_fails_closed_on_multiple_rows(
    caplog: pytest.LogCaptureFixture,
) -> None:
    assert issubclass(MembershipDataIntegrityError, MembershipLookupUnavailable)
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
        PROJECT_URL,
        "sb_publishable_example",
        "user-access-value",
        http_client=FakeHTTPClient(FakeHTTPResponse([row, row])),
    )
    with (
        caplog.at_level(logging.ERROR, logger="lta.identity"),
        pytest.raises(MembershipDataIntegrityError),
    ):
        asyncio.run(
            repository.get_membership(
                user_id=user_id, organization_id=organization_id
            )
        )
    assert any(
        record.levelno == logging.ERROR
        and "multiple organization membership rows" in record.getMessage()
        and "user-access-value" not in record.getMessage()
        and "sb_publishable_example" not in record.getMessage()
        for record in caplog.records
    )

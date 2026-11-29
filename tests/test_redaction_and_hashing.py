from __future__ import annotations

import base64
import urllib.parse

import pytest

from app.hashing import keyed_digest
from app.redaction import find_encoded_pii

def _b64(raw: str, urlsafe: bool = False) -> str:
    data = raw.encode("utf-8")
    enc = base64.urlsafe_b64encode(data) if urlsafe else base64.b64encode(data)
    return enc.decode("ascii")

def _hex(raw: str) -> str:
    return raw.encode("utf-8").hex()

def _url(raw: str) -> str:
    return urllib.parse.quote(raw, safe="")

@pytest.mark.parametrize(("encoding", "encoded_token"), [("base64", _b64("SSN: 123-45-6789")), ("base64", _b64("token=sk-test_secret_key_1234567890", urlsafe=True)), ("hex", _hex("SSN 123-45-6789")), ("hex", _hex("api_key=sk-test_secret_key_1234567890")), ("url", "%20%31%32%33%2D%34%35%2D%36%37%38%39"), ("url", "%20%73%6B%2D%74%65%73%74%5F%73%65%63%72%65%74%5F%6B%65%79%5F%31%32%33%34%35%36%37%38%39%30")])
def test_find_encoded_pii_detects_formats(encoding: str, encoded_token: str) -> None:
    assert encoding in find_encoded_pii(f"Prefix {encoded_token} suffix")

@pytest.mark.parametrize("benign_payload", ["", "Plain text without secrets or SSNs.", f"Benign base64: {_b64('just a normal hello world message')}", f"Benign hex: {_hex('hello world diagnostic string')}", f"Benign url: {_url('hello world safe query text')}"])
def test_find_encoded_pii_ignores_benign_inputs(benign_payload: str) -> None:
    assert find_encoded_pii(benign_payload) == []

def test_find_encoded_pii_respects_max_scan_chars() -> None:
    padded = ("A" * 200) + _b64("SSN: 123-45-6789")
    assert find_encoded_pii(padded, max_scan_chars=50) == []
    assert "base64" in find_encoded_pii(padded, max_scan_chars=500)

def test_keyed_digest_domain_separation_and_value_sensitivity(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LUCID_DIGEST_SECRET", "unit-test-digest-secret-key")
    d_in = keyed_digest("same-payload", "shadow-input")
    d_san = keyed_digest("same-payload", "shadow-sanitized")
    d_other = keyed_digest("different-payload", "shadow-input")
    assert len(d_in) == 64
    assert keyed_digest("same-payload", "shadow-input") == d_in
    assert d_in != d_san
    assert d_in != d_other

def test_keyed_digest_responds_to_configured_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LUCID_DIGEST_SECRET", "secret-alpha")
    alpha = keyed_digest("probe-value", "shadow-input")
    monkeypatch.setenv("LUCID_DIGEST_SECRET", "secret-beta")
    beta = keyed_digest("probe-value", "shadow-input")
    assert alpha != beta

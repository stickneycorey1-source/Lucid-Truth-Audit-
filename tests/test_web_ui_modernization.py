from __future__ import annotations

import json
import os
import re
import secrets
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from urllib.parse import urlsplit

import lta.app as lta_app
from lta.config import HASH_VERSION, Settings, TenantConfig, hash_api_key

REPO_ROOT = Path(__file__).resolve().parent.parent


class _DocumentInspector(HTMLParser):
    """Lightweight HTML parser collecting tags, attributes, scripts, and styles."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.elements: list[tuple[str, dict[str, str | None]]] = []
        self.scripts: list[tuple[dict[str, str | None], str]] = []
        self.styles: list[str] = []
        self._in_script: dict[str, str | None] | None = None
        self._script_chunks: list[str] = []
        self._in_style = False
        self._style_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {name.lower(): value for name, value in attrs}
        tag_lower = tag.lower()
        self.elements.append((tag_lower, attr_map))
        if tag_lower == "script":
            self._in_script = attr_map
            self._script_chunks = []
        elif tag_lower == "style":
            self._in_style = True
            self._style_chunks = []

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {name.lower(): value for name, value in attrs}
        tag_lower = tag.lower()
        self.elements.append((tag_lower, attr_map))
        if tag_lower == "script":
            self.scripts.append((attr_map, ""))

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        if tag_lower == "script" and self._in_script is not None:
            self.scripts.append((self._in_script, "".join(self._script_chunks)))
            self._in_script = None
            self._script_chunks = []
        elif tag_lower == "style" and self._in_style:
            self.styles.append("".join(self._style_chunks))
            self._in_style = False
            self._style_chunks = []

    def handle_data(self, data: str) -> None:
        if self._in_script is not None:
            self._script_chunks.append(data)
        if self._in_style:
            self._style_chunks.append(data)

    def by_tag(self, tag: str) -> list[dict[str, str | None]]:
        tag_lower = tag.lower()
        return [attrs for name, attrs in self.elements if name == tag_lower]

    def by_id(self, element_id: str) -> list[tuple[str, dict[str, str | None]]]:
        return [(name, attrs) for name, attrs in self.elements if attrs.get("id") == element_id]

    def inline_event_handlers(self) -> list[tuple[str, str]]:
        return [
            (tag, attr)
            for tag, attrs in self.elements
            for attr in attrs
            if attr.startswith("on")
        ]

    def canonical_hrefs(self) -> list[str]:
        return [
            attrs["href"]
            for attrs in self.by_tag("link")
            if attrs.get("rel") and "canonical" in attrs["rel"].lower().split() and attrs.get("href")
        ]

    def executable_scripts(self) -> list[tuple[dict[str, str | None], str]]:
        non_exec_types = {"application/ld+json", "application/json", "importmap"}
        return [
            (attrs, body)
            for attrs, body in self.scripts
            if (attrs.get("type") or "").strip().lower() not in non_exec_types
        ]

    def css_text(self) -> str:
        return "\n".join(self.styles)


def _parse_html(markup: str) -> _DocumentInspector:
    parser = _DocumentInspector()
    parser.feed(markup)
    parser.close()
    return parser


def _has_class(attrs: dict[str, str | None], class_name: str) -> bool:
    return class_name in (attrs.get("class") or "").split()


def _assert_skip_link(doc: _DocumentInspector, expected_target: str) -> None:
    skip_links = [
        attrs for attrs in doc.by_tag("a") if _has_class(attrs, "skip-link")
    ]
    assert len(skip_links) == 1
    assert skip_links[0].get("href") == f"#{expected_target}"
    assert doc.by_id(expected_target)


def _assert_docs_url_fixed(doc: _DocumentInspector) -> None:
    hrefs = [attrs.get("href") or "" for attrs in doc.by_tag("a")]
    github_docs_links = [
        urlsplit(href)
        for href in hrefs
        if urlsplit(href).scheme == "https"
        and urlsplit(href).hostname == "github.com"
        and "/docs" in urlsplit(href).path
    ]
    assert github_docs_links
    assert all("Lucid-Truth-Audit-" in parsed.path for parsed in github_docs_links)
    assert all("/Truvell/" not in parsed.path for parsed in github_docs_links)


@pytest.fixture
def ui_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    bootstrap_val = secrets.token_urlsafe(48)
    gateway_val = os.urandom(24).hex()
    hmac_material = os.urandom(32)
    monkeypatch.setenv("LTA_PUBLIC_BETA_BOOTSTRAP_KEY", bootstrap_val)
    monkeypatch.setenv(
        "LTA_PUBLIC_BETA_ALLOWED_ORIGINS", "http://testserver,https://testserver"
    )
    digest = hash_api_key(gateway_val, hmac_material)
    tenant = TenantConfig(
        tenant_id="ui-test-tenant",
        key_hash=digest,
        key_hash_version=HASH_VERSION,
        role="client",
        policy_pack="general_enterprise",
        provider="mock",
        upstream_model="lta-public-mock",
        rate_limit_rpm=10,
        metadata={"capabilities": ["public_beta"]},
    )
    settings = Settings(
        policy_dir="policy_packs",
        audit_db_url=f"sqlite:///{tmp_path / 'ui-modernization-audit.db'}",
        redis_url="",
        environment="test",
        default_provider="mock",
        tenants={digest: tenant},
        api_key_pepper=hmac_material,
    )
    app = lta_app.create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield client


def test_public_beta_csp_markup_and_accessibility(ui_client: TestClient) -> None:
    response = ui_client.get("/public")
    assert response.status_code == 200
    html = response.text
    doc = _parse_html(html)

    csp = response.headers.get("content-security-policy", "")
    assert "script-src 'self'" in csp
    assert "object-src 'none'" in csp

    assert doc.inline_event_handlers() == []
    assert len(doc.scripts) == 1
    script_attrs, script_body = doc.scripts[0]
    assert script_attrs.get("src") == "/truvell-public.js"
    assert "defer" in script_attrs
    assert script_body.strip() == ""
    assert '<script src="/truvell-public.js" defer></script>' in html

    toggle_matches = doc.by_id("toggleApiKey")
    assert len(toggle_matches) == 1
    toggle_tag, toggle_attrs = toggle_matches[0]
    assert toggle_tag == "button"
    assert toggle_attrs.get("type") == "button"
    assert toggle_attrs.get("aria-pressed") == "false"

    preset_buttons = [
        attrs
        for attrs in doc.by_tag("button")
        if _has_class(attrs, "preset-chip")
    ]
    assert len(preset_buttons) == 3
    assert all(attrs.get("type") == "button" for attrs in preset_buttons)
    assert all(attrs.get("data-prompt") for attrs in preset_buttons)

    assert len(doc.by_id("charCount")) == 1
    clear_matches = doc.by_id("clearChat")
    assert len(clear_matches) == 1
    assert clear_matches[0][0] == "button"
    assert clear_matches[0][1].get("type") == "button"

    _assert_skip_link(doc, "mainContent")
    css = doc.css_text()
    assert ":focus-visible" in css
    assert "prefers-reduced-motion" in css

    for forbidden in (
        "truvell-public-beta",
        "X-Public-Beta-Key",
        "localStorage",
        "sessionStorage",
    ):
        assert forbidden not in html

    script_response = ui_client.get("/truvell-public.js")
    assert script_response.status_code == 200
    script = script_response.text
    assert "isComposing" in script
    assert "229" in script
    assert "localStorage" not in script
    assert "sessionStorage" not in script
    for required in (
        "X-Public-Beta-Key",
        "/api/public/session",
        "/api/public/chat",
        "chatPendingGeneration",
        "sessionGeneration",
    ):
        assert required in script


def test_dashboard_aria_tabs_controls_and_links(ui_client: TestClient) -> None:
    response = ui_client.get("/dashboard")
    assert response.status_code == 200
    html = response.text
    doc = _parse_html(html)

    assert doc.inline_event_handlers() == []
    exec_scripts = doc.executable_scripts()
    assert len(exec_scripts) == 1
    assert exec_scripts[0][0].get("src") == "/dashboard.js"
    assert "defer" in exec_scripts[0][0]
    assert exec_scripts[0][1].strip() == ""

    tablists = [attrs for _, attrs in doc.elements if attrs.get("role") == "tablist"]
    tabs = [attrs for _, attrs in doc.elements if attrs.get("role") == "tab"]
    panels = [attrs for _, attrs in doc.elements if attrs.get("role") == "tabpanel"]
    assert len(tablists) == 1
    assert len(tabs) == 3
    assert len(panels) == 3

    selected_tabs = [t for t in tabs if t.get("aria-selected") == "true"]
    inactive_tabs = [t for t in tabs if t.get("aria-selected") == "false"]
    assert len(selected_tabs) == 1
    assert selected_tabs[0].get("tabindex") == "0"
    assert len(inactive_tabs) == 2
    assert all(t.get("tabindex") == "-1" for t in inactive_tabs)

    panel_ids = {p.get("id") for p in panels}
    tab_ids = {t.get("id") for t in tabs}
    assert {t.get("aria-controls") for t in tabs} == panel_ids
    assert {p.get("aria-labelledby") for p in panels} == tab_ids

    for toggle_id, target_input in (
        ("toggleApiKey", "apiKey"),
        ("toggleShadowKey", "shadowKey"),
    ):
        matches = doc.by_id(toggle_id)
        assert len(matches) == 1
        tag, attrs = matches[0]
        assert tag == "button"
        assert attrs.get("type") == "button"
        assert attrs.get("aria-pressed") == "false"
        assert attrs.get("aria-controls") == target_input

    assert len(doc.by_id("apiKeyStatus")) == 1
    assert len(doc.by_id("shadowKeyStatus")) == 1
    assert "page memory only" in html

    refresh_matches = doc.by_id("refreshStatus")
    assert len(refresh_matches) == 1
    assert refresh_matches[0][0] == "button"
    assert refresh_matches[0][1].get("type") == "button"

    scan_presets = [
        attrs for attrs in doc.by_tag("button") if attrs.get("data-scan-preset")
    ]
    assert len(scan_presets) >= 3
    assert all(attrs.get("type") == "button" for attrs in scan_presets)

    assert doc.canonical_hrefs() == ["https://truvell.live/dashboard"]
    assert "truvell.live//" not in html
    _assert_docs_url_fixed(doc)
    assert any(attrs.get("href") == "/public" for attrs in doc.by_tag("a"))

    _assert_skip_link(doc, "mainContent")
    assert ":focus-visible" in doc.css_text()
    assert "localStorage" not in html
    assert "sessionStorage" not in html

    script_response = ui_client.get("/dashboard.js")
    assert script_response.status_code == 200
    script = script_response.text
    for key_name in ("ArrowRight", "ArrowDown", "ArrowUp", "ArrowLeft", "Home", "End"):
        assert key_name in script
    assert "localStorage" not in script
    assert "sessionStorage" not in script


def test_simulator_dom_clearing_tables_and_metadata(ui_client: TestClient) -> None:
    response = ui_client.get("/simulator")
    assert response.status_code == 200
    html = response.text
    doc = _parse_html(html)

    assert doc.inline_event_handlers() == []
    assert doc.canonical_hrefs() == ["https://truvell.live/simulator"]
    assert "truvell.live//" not in html
    _assert_docs_url_fixed(doc)
    assert any(attrs.get("href") == "/public" for attrs in doc.by_tag("a"))

    table_headers = doc.by_tag("th")
    assert len(table_headers) > 0
    assert all(attrs.get("scope") == "col" for attrs in table_headers)

    _assert_skip_link(doc, "mainContent")
    assert ":focus-visible" in doc.css_text()

    script_response = ui_client.get("/simulator.js")
    assert script_response.status_code == 200
    script = script_response.text
    assert "replaceChildren()" in script
    assert re.search(r"while\s*\([^)]*\)[^{;]*removeChild", script) is None
    assert "removeChild" not in script
    for marker in (
        "production_evidence:false",
        "cryptographically_signed:false",
        "LTA_SYNTHETIC_BUSINESS_SIMULATION",
    ):
        assert marker in script


def test_site_pages_and_standalone_html_contracts(ui_client: TestClient) -> None:
    home_res = ui_client.get("/")
    glossary_res = ui_client.get("/glossary")
    assert home_res.status_code == 200
    assert glossary_res.status_code == 200

    home_html = home_res.text
    glossary_html = glossary_res.text
    static_index_html = (REPO_ROOT / "static" / "index.html").read_text(encoding="utf-8")
    root_index_html = (REPO_ROOT / "index.html").read_text(encoding="utf-8")

    home_doc = _parse_html(home_html)
    glossary_doc = _parse_html(glossary_html)
    static_doc = _parse_html(static_index_html)
    root_doc = _parse_html(root_index_html)

    for name, markup, doc in (
        ("/", home_html, home_doc),
        ("/glossary", glossary_html, glossary_doc),
        ("static/index.html", static_index_html, static_doc),
        ("index.html", root_index_html, root_doc),
    ):
        assert ":focus-visible" in doc.css_text(), f"{name} missing :focus-visible"
        assert "truvell.live//" not in markup, f"{name} contains double-slash URL"
        assert doc.inline_event_handlers() == [], f"{name} has inline on*= handler"

    assert re.search(r"color-scheme\s*:\s*dark", glossary_doc.css_text())
    assert re.search(r"color-scheme\s*:\s*dark", static_doc.css_text())

    assert home_doc.canonical_hrefs() == ["https://truvell.live/"]
    assert glossary_doc.canonical_hrefs() == ["https://truvell.live/glossary"]
    assert static_doc.canonical_hrefs() == ["https://truvell.live/"]
    assert root_doc.canonical_hrefs() == ["https://truvell.live/"]

    # Homepage relative navigation, native mobile menu, motion, and inquiry form contract.
    home_hrefs = {attrs.get("href") for attrs in home_doc.by_tag("a")}
    for relative_route in ("/dashboard", "/glossary", "/simulator", "/public"):
        assert relative_route in home_hrefs
    assert not any(
        href and href.startswith(("https://truvell.live/", "http://truvell.live/"))
        for href in home_hrefs
    )
    assert any(
        _has_class(attrs, "mobile-nav") for attrs in home_doc.by_tag("details")
    )
    _assert_skip_link(home_doc, "top")
    assert "prefers-reduced-motion" in home_doc.css_text()
    assert any("data-inquiry-form" in attrs for attrs in home_doc.by_tag("form"))
    assert '<script src="/intake.js" defer></script>' in home_html

    # Glossary skip link.
    _assert_skip_link(glossary_doc, "mainContent")

    # Root index.html JSON-LD metadata and skip link.
    _assert_skip_link(root_doc, "mainContent")
    json_ld_blocks = [
        body
        for attrs, body in root_doc.scripts
        if (attrs.get("type") or "").strip().lower() == "application/ld+json"
    ]
    assert len(json_ld_blocks) == 1
    ld_data = json.loads(json_ld_blocks[0])
    assert ld_data["softwareVersion"] == "2.4.3"
    assert ld_data["url"] == "https://truvell.live/"

    # static/index.html inline handlers, live status regions, skip link, and outline rules.
    _assert_skip_link(static_doc, "mainContent")
    assert "onclick=" not in static_index_html.lower()
    assert any(attrs.get("role") == "status" for _, attrs in static_doc.elements)
    assert any(attrs.get("aria-live") == "polite" for _, attrs in static_doc.elements)
    static_css = static_doc.css_text()
    outline_none_rules = re.findall(
        r"([^{}]+)\{[^{}]*outline\s*:\s*none\b[^{}]*\}", static_css
    )
    assert all(":focus-visible" in selector for selector in outline_none_rules)

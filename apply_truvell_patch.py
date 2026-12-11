#!/usr/bin/env python3
from __future__ import annotations

import py_compile
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent

MIDDLEWARE_SNIPPET = '''
@app.middleware("http")
async def truvell_robots_and_brand_headers(request, call_next):
    response = await call_next(request)
    host = request.headers.get("host", "").lower()
    if "onrender.com" in host:
        response.headers["X-Robots-Tag"] = "noindex, nofollow"
    else:
        for hdr in list(response.headers.keys()):
            if hdr.lower() == "x-robots-tag":
                del response.headers[hdr]
    response.headers.setdefault("X-Powered-By", "Truvell")
    return response
'''.strip("\n")

ROOT_ROUTE_SNIPPET = '''
@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)
async def truvell_root():
    return {
        "service": "Truvell",
        "status": "operational",
        "docs": "/docs",
        "openapi": "/openapi.json",
        "readiness": "/readyz",
    }
'''.strip("\n")


def patch_app_file(path: Path) -> bool:
    original = path.read_text(encoding="utf-8")
    updated = original

    route_pattern = re.compile(
        r'^([ \t]*)@app\.get\(\s*(["\'])(/|/healthz|/readyz)\2([^)]*)\)[ \t]*$',
        re.MULTILINE,
    )

    def _upgrade_route(match: re.Match[str]) -> str:
        indent, quote, route_path, rest = match.groups()
        rest_clean = rest.strip()
        if "methods=" in rest_clean:
            return match.group(0)
        if rest_clean.startswith(","):
            return f'{indent}@app.api_route({quote}{route_path}{quote}, methods=["GET", "HEAD"]{rest})'
        if rest_clean:
            return f'{indent}@app.api_route({quote}{route_path}{quote}, methods=["GET", "HEAD"], {rest_clean})'
        return f'{indent}@app.api_route({quote}{route_path}{quote}, methods=["GET", "HEAD"])'

    updated = route_pattern.sub(_upgrade_route, updated)

    updated = re.sub(
        r'(title\s*=\s*["\'])Lucid-Truth-Audit([^"\']*)(["\'])',
        r'\1Truvell\2\3',
        updated,
    )
    updated = updated.replace(
        "Lucid-Truth-Audit startup complete",
        "Truvell startup complete",
    )

    has_root = bool(re.search(r'@app\.(?:get|api_route)\(\s*["\']/["\']', updated))
    if not has_root:
        if 'if __name__ == "__main__":' in updated:
            updated = updated.replace(
                'if __name__ == "__main__":',
                f'{ROOT_ROUTE_SNIPPET}\n\n\nif __name__ == "__main__":',
                1,
            )
        else:
            updated = updated.rstrip() + f"\n\n\n{ROOT_ROUTE_SNIPPET}\n"

    if "truvell_robots_and_brand_headers" not in updated:
        app_init_match = re.search(
            r'^app\s*=\s*FastAPI\([\s\S]*?^\)[ \t]*$',
            updated,
            re.MULTILINE,
        )
        if app_init_match:
            insert_pos = app_init_match.end()
            updated = (
                updated[:insert_pos]
                + "\n\n"
                + MIDDLEWARE_SNIPPET
                + updated[insert_pos:]
            )

    if updated == original:
        print(f"[OK] {path.relative_to(ROOT)} already up to date.")
        return False

    path.write_text(updated, encoding="utf-8")
    try:
        py_compile.compile(str(path), doraise=True)
    except py_compile.PyCompileError as exc:
        path.write_text(original, encoding="utf-8")
        print(f"[ERROR] Syntax check failed; rolled back cleanly:\n{exc}")
        sys.exit(1)

    print(f"[PATCHED] {path.relative_to(ROOT)}")
    return True


def scrub_readme_badges() -> None:
    for candidate in sorted(ROOT.glob("README*.md")):
        text = candidate.read_text(encoding="utf-8")
        new_text = re.sub(
            r'\[!\[License:\s*MIT\]\([^\)]+\)\]\([^\)]+\)',
            "![License: Proprietary](https://img.shields.io/badge/License-Proprietary%20(All%20Rights%20Reserved)-blue)",
            text,
            flags=re.IGNORECASE,
        )
        new_text = re.sub(
            r'\bLicensed under the MIT License\b',
            "Licensed under Proprietary (All Rights Reserved — Evaluation Only)",
            new_text,
            flags=re.IGNORECASE,
        )
        if new_text != text:
            candidate.write_text(new_text, encoding="utf-8")
            print(f"[PATCHED] {candidate.relative_to(ROOT)}")


def main() -> None:
    targets = [p for p in [ROOT / "lta" / "app.py", ROOT / "app" / "main.py"] if p.exists()]
    if not targets:
        print("[ERROR] Run from inside Lucid-Truth-Audit- repo root.")
        sys.exit(1)

    for target in targets:
        patch_app_file(target)

    scrub_readme_badges()

    res = subprocess.run([sys.executable, "-m", "pytest", "-q", "--maxfail=5"], cwd=ROOT)
    if res.returncode != 0:
        sys.exit(res.returncode)

    subprocess.run(["git", "diff", "--stat"], cwd=ROOT)
    print("\n[SUCCESS] Patch verified and pytest green.")


if __name__ == "__main__":
    main()

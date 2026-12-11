import py_compile, re, sys
from pathlib import Path

ROOT = Path.cwd()
targets = [p for p in [ROOT / "lta/app.py", ROOT / "app/main.py"] if p.exists()]
if not targets:
    sys.exit("ERROR: Run inside Lucid-Truth-Audit- folder")

path = targets[0]
orig = path.read_text(encoding="utf-8")
txt = re.sub(
    r'^([ \t]*)@app\.get\(\s*(["\'])(/|/healthz|/readyz)\2([^)]*)\)[ \t]*$',
    lambda m: f'{m.group(1)}@app.api_route({m.group(2)}{m.group(3)}{m.group(2)}, methods=["GET","HEAD"]{m.group(4)})'
    if "methods=" not in m.group(4) else m.group(0),
    orig,
    flags=re.MULTILINE,
)
txt = re.sub(r'(title\s*=\s*["\'])Lucid-Truth-Audit([^"\']*)(["\'])', r'\1Truvell\2\3', txt)
txt = txt.replace("Lucid-Truth-Audit startup complete", "Truvell startup complete")

if not re.search(r'@app\.(?:get|api_route)\(\s*["\']/["\']', txt):
    txt += '\n\n@app.api_route("/", methods=["GET", "HEAD"], include_in_schema=False)\nasync def root():\n    return {"service": "Truvell", "status": "operational", "readiness": "/readyz"}\n'

MW = '\n@app.middleware("http")\nasync def truvell_hdrs(req, call_next):\n    r = await call_next(req)\n    if "onrender.com" in req.headers.get("host", "").lower():\n        r.headers["X-Robots-Tag"] = "noindex, nofollow"\n    else:\n        for k in list(r.headers):\n            if k.lower() == "x-robots-tag": del r.headers[k]\n    r.headers.setdefault("X-Powered-By", "Truvell")\n    return r\n'
if "truvell_hdrs" not in txt:
    txt = re.sub(r'(^app\s*=\s*FastAPI\([\s\S]*?^\)[ \t]*$)', lambda m: m.group(1) + "\n" + MW, txt, count=1, flags=re.MULTILINE)

path.write_text(txt, encoding="utf-8")
try:
    py_compile.compile(str(path), doraise=True)
except Exception as e:
    path.write_text(orig, encoding="utf-8")
    sys.exit(f"Syntax error rolled back: {e}")

for md in ROOT.glob("README*.md"):
    t = md.read_text(encoding="utf-8")
    n = re.sub(r'\[!\[License:\s*MIT\]\([^\)]+\)\]\([^\)]+\)', '![License: Proprietary](https://img.shields.io/badge/License-Proprietary-blue)', t, flags=re.I)
    if n != t: md.write_text(n, encoding="utf-8")

print("PATCH OK:", path.relative_to(ROOT))

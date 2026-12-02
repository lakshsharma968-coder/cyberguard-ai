#!/usr/bin/env python3
"""Build dist/cyberguard-standalone.html: one self-contained file (CSS, JS and data inlined).

Handy for demos: it opens straight from disk and can be hosted anywhere. Usage:  python tools/build_standalone.py
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FE, DATA = ROOT / "frontend", ROOT / "data"
html = (FE / "index.html").read_text(encoding="utf-8")

css = (FE / "css" / "styles.css").read_text(encoding="utf-8")
html = html.replace('<link rel="stylesheet" href="css/styles.css">', f"<style>\n{css}\n</style>")

inline = {n: json.loads((DATA / n).read_text(encoding="utf-8")) for n in
          ["rules.json", "scenarios.json", "knowledge.json", "cve_categories.json", "incidents.json", "real_cve_data.json"]}
blob = json.dumps(inline, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")
data_tag = f"<script>window.CG_INLINE={blob};</script>"

def script(m: re.Match) -> str:
    src = m.group(1)
    code = (FE / src).read_text(encoding="utf-8")
    assert "</script" not in code.lower(), src
    prefix = data_tag + "\n" if src == "js/data.js" else ""
    return f"{prefix}<script>\n{code}\n</script>"

html = re.sub(r'<script src="([^"]+)"></script>', script, html)
out = ROOT / "dist" / "cyberguard-standalone.html"
out.parent.mkdir(exist_ok=True)
out.write_text(html, encoding="utf-8")
print(f"wrote {out.relative_to(ROOT)} ({out.stat().st_size // 1024} KB)")

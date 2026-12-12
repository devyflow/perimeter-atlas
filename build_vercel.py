"""Stage a clean, reproducible Vercel release from explicitly listed files."""

import argparse
import json
import shutil
from pathlib import Path

from atlas import demo_views


ROOT = Path(__file__).resolve().parent
RELEASE_FILES = {
    "atlas.py": "atlas.py",
    "engine.py": "engine.py",
    "attribution.py": "attribution.py",
    "environment.py": "environment.py",
    "intake.py": "intake.py",
    "hosting/vercel.json": "vercel.json",
    "hosting/api/evidence.py": "api/evidence.py",
    "hosting/hosted.js": "public/hosted.js",
    "web/app.js": "public/app.js",
    "web/intake.js": "public/intake.js",
    "web/case-study.html": "public/case-study.html",
    "web/case-study.pdf": "public/case-study.pdf",
    "web/favicon.svg": "public/favicon.svg",
    "web/discovery-proof.json": "public/discovery-proof.json",
}


def initial_summary(snapshot):
    assets = snapshot["assets"]
    endpoints = snapshot["endpoints"]
    applicable = [row for row in snapshot["findings"] if row["verdict"] == "Applicable"]
    entries = (
        ("Sites and systems", len(assets), f"{sum(not item['registered'] for item in assets)} missing from the owner’s list"),
        ("API routes", len(endpoints), f"{sum(not item['documented'] for item in endpoints)} missing from the API docs"),
        ("Issues that apply", len(applicable), f"{sum(item['risk'] >= 85 for item in applicable)} urgent"),
        ("External suppliers", len(snapshot["third_parties"]), f"{len(snapshot['dependencies'])} links to assets"),
    )
    metrics = "".join(
        f"<div><dt>{label}</dt><dd>{count}</dd><span>{detail}</span></div>" for label, count, detail in entries
    )
    return f'<dl id="initial-demo-summary" class="metrics" aria-label="Synthetic morning review">{metrics}</dl>'


def stage(target):
    target = target.resolve()
    if target == ROOT or target.is_relative_to(ROOT) or ROOT.is_relative_to(target):
        raise ValueError("Use an empty release directory outside the working project.")
    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        raise ValueError("Release staging requires an empty directory.")
    for relative, destination in RELEASE_FILES.items():
        source = ROOT / relative
        if not source.is_file() or source.is_symlink():
            raise ValueError(f"Expected a regular release file at {relative}.")
        output = target / destination
        output.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, output)
    template = (ROOT / "web" / "index.html").read_text(encoding="utf-8")
    marker = '  <script src="/app.js" defer></script>'
    stylesheet_link = '<link rel="stylesheet" href="/style.css">'
    if template.count(marker) != 1 or template.count(stylesheet_link) != 1:
        raise ValueError("Could not locate the assets in the static template.")
    css = (ROOT / "web" / "style.css").read_text(encoding="utf-8")
    demo = demo_views()
    index = template.replace(marker, '  <script src="/hosted.js" defer></script>\n' + marker)
    index = index.replace(stylesheet_link, f"<style>\n{css}\n</style>")
    index = index.replace("<!-- atlas-demo-preload -->",
                          '<link rel="preload" href="/demo.json" as="fetch" crossorigin="anonymous" fetchpriority="low">')
    index = index.replace("<!-- atlas-demo-summary -->", initial_summary(demo["initial"]["snapshot"]))
    (target / "public" / "index.html").write_text(index, encoding="utf-8")
    (target / "public" / "demo.json").write_text(json.dumps(demo, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    staged = {item.relative_to(target).as_posix() for item in target.rglob("*") if item.is_file()}
    expected = set(RELEASE_FILES.values()) | {"public/index.html", "public/demo.json"}
    if staged != expected:
        raise RuntimeError("The release contents did not match the explicit manifest.")
    return staged


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    target = parser.parse_args().target
    files = stage(target)
    print(f"Staged {len(files)} release files in {target.resolve()}")

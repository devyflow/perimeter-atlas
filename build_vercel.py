"""Stage a clean, reproducible Vercel release from explicitly listed files."""

import argparse
import hashlib
import json
import shutil
from pathlib import Path

from atlas import fixture
from engine import analyze, changes_between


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
    "web/style.css": "public/style.css",
}


def demo_views():
    snapshots = []
    for label in ("baseline", "current", "next"):
        snapshot = analyze({**fixture(label), "demo": True})
        identifier = hashlib.sha256((snapshot["captured"] + snapshot["label"]).encode()).hexdigest()[:24]
        snapshots.append({"id": identifier, **snapshot})
    result = {}
    for key, index in (("initial", 1), ("followup", 2)):
        current, previous = snapshots[index], snapshots[index - 1]
        result[key] = {
            "origin": "demo", "snapshot": current, "previous": previous,
            "changes": changes_between(previous, current),
            "timeline": [{
                "id": item["id"], "label": item["label"], "captured": item["captured"],
                "assets": len(item["assets"]),
                "applicable": sum(finding["verdict"] == "Applicable" for finding in item["findings"]),
            } for item in snapshots[:index + 1]],
        }
    return result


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
    if template.count(marker) != 1:
        raise ValueError("Could not locate the application script in the static template.")
    index = template.replace(marker, '  <script src="/hosted.js" defer></script>\n' + marker)
    (target / "public" / "index.html").write_text(index, encoding="utf-8")
    (target / "public" / "demo.json").write_text(json.dumps(demo_views(), ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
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

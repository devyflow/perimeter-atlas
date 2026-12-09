"""Rebuild the synthetic evidence fixture from a retained offline archive."""

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if __package__ in ("", None):
    sys.path.insert(0, str(ROOT))

from atlas import read_evidence
from collector import archive_batch

ARCHIVE = ROOT / "tools" / "collector_archive.json"
FIXTURE = ROOT / "fixtures" / "collector-mocked.json"


def regenerate():
    archive = read_evidence(ARCHIVE)
    if archive.get("synthetic") is not True:
        raise ValueError("Release fixtures require synthetic archive evidence.")
    return {
        "synthetic": True,
        "provenance": "Retained output from mocked DNS, TCP/TLS, CT and HTTP calls. Mock infrastructure names use reserved domains.",
        "original_collector_sha256": archive["original_collector_sha256"],
        "collector_sha256": hashlib.sha256((ROOT / "collector.py").read_bytes()).hexdigest(),
        "batch": archive_batch(archive, authorized=True),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    result = regenerate()
    if args.check:
        if read_evidence(FIXTURE) != result:
            parser.exit(1, "Collector fixture drift. Run python -B tools/regen_collector_fixture.py.\n")
        print("Collector fixture and offline collector digest match.")
        return
    FIXTURE.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("Regenerated synthetic collector fixture.")


if __name__ == "__main__":
    main()

"""Convert retained collector exports into validated Atlas batches offline."""

import argparse
import json
from pathlib import Path

from atlas import read_evidence, unwrap_batch
from engine import EvidenceError, analyze


def archive_batch(payload, *, authorized=False):
    if authorized is not True:
        raise EvidenceError("Pass --authorized to confirm permission to use the retained evidence.")
    raw = unwrap_batch(payload)
    batch = {**raw, "completeness": "partial"}
    result = analyze(batch)
    if result["excluded"] or result["quarantined"]:
        raise EvidenceError("The archive contains out-of-scope or malformed observations.")
    return {**batch, "scope": result["scope"]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--authorized", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if not args.authorized:
            raise EvidenceError("Pass --authorized to confirm permission to use the retained evidence.")
        batch = archive_batch(read_evidence(args.archive), authorized=True)
        args.out.write_text(json.dumps(batch, indent=2) + "\n", encoding="utf-8", newline="\n")
    except (OSError, EvidenceError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()

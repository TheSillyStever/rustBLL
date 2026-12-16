"""
assemble complete, partial, or ambiguous communication channels from classify_roles.py output
"""

import argparse
import json
from pathlib import Path
from urllib.parse import quote, urlsplit


URI_SAFE = ":/?&=+%#[]!$'()*,;@~" # see llm usage 14.12.2026 / ~17:00


def assemble_from_parts(call):
    by_role = {}
    for s in call.get("slices", []):
        if s.get("relevance") == "evidenced" and s.get("role") in ("scheme", "host", "path"):
            if s["role"] not in by_role:
                by_role[s["role"]] = s

    # only complete 3part calls; return none if path is missing
    if "scheme" not in by_role or "host" not in by_role or "path" not in by_role:
        return None

    scheme = by_role["scheme"]["text"].lower()
    host = by_role["host"]["text"].lower()
    raw = scheme + "://" + host + by_role["path"]["text"]
    u = urlsplit(raw)
    return {
        "raw": raw,
        "uri": quote(raw, safe=URI_SAFE),
        "scheme": scheme,
        "host": host,
        "port": u.port,
        "path": u.path or "/",
        "query": u.query,
        "fragment": u.fragment,
        "encoding": by_role["scheme"].get("encoding", "utf-8"),
        "status": "complete",
        "association": "ordered component roles within one call",
        "site": call.get("site"),
        "callee": call.get("callee"),
        "fn_ea": call.get("fn_ea"),
        "artifact_ids": [
            by_role["scheme"].get("artifact_id"),
            by_role["host"].get("artifact_id"),
            by_role["path"].get("artifact_id"),
        ],
    }


def assemble_report(data):
    channels = []

    for call in data.get("calls", []):
        part_ch = assemble_from_parts(call)
        if part_ch is not None:
            part_ch["id"] = "CH" + str(len(channels) + 1)
            channels.append(part_ch)
            continue

        for s in call.get("slices", []):
            parsed = s.get("parsed")
            if parsed is None or s.get("relevance") == "irrelevant":
                continue

            if s.get("relevance") == "evidenced" and s.get("role") == "url":
                status, assoc = "complete", "evidenced url argument at explicit sink"
            else:
                status, assoc = "ambiguous", "uri at untyped call; network role unproven"

            channels.append({
                "id": "CH" + str(len(channels) + 1),
                "raw": parsed["raw"],
                "uri": parsed["uri"],
                "scheme": parsed["scheme"],
                "host": parsed["host"],
                "port": parsed["port"],
                "path": parsed["path"],
                "query": parsed["query"],
                "fragment": parsed["fragment"],
                "encoding": s.get("encoding", "utf-8"),
                "status": status,
                "association": assoc,
                "site": call.get("site"),
                "callee": call.get("callee"),
                "fn_ea": call.get("fn_ea"),
                "artifact_ids": [s.get("artifact_id")] if s.get("artifact_id") else [],
            })

    return {
        "schema": 1,
        "stage": "channel_assembly",
        "channels": channels,
        "warnings": data.get("warnings", {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path)
    parser.add_argument("dst", type=Path)
    args = parser.parse_args()
    data = json.loads(args.src.read_text(encoding="utf-8"))
    result = assemble_report(data)
    args.dst.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()

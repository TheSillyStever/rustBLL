"""
assemble complete, partial, or ambiguous communication channels from classify_roles.py output
"""

import argparse
import json
from pathlib import Path
from urllib.parse import quote, urlsplit
from collections import Counter


URI_SAFE = ":/?&=+%#[]!$'()*,;@~" # see llm usage 14.12.2026 / ~17:00


def build_channel(call, parsed, status, association, artifact_ids, encoding, missing_roles=()):
    return {
        "raw": parsed["raw"],
        "uri": parsed["uri"],
        "scheme": parsed["scheme"],
        "host": parsed["host"],
        "port": parsed["port"],
        "path": parsed["path"],
        "query": parsed["query"],
        "fragment": parsed["fragment"],
        "encoding": encoding,
        "method": None,
        "status": status,
        "association": association,
        "missing_roles": list(missing_roles),
        "call_id": call.get("id"),
        "site": call.get("site"),
        "callee": call.get("callee"),
        "sink_kind": call.get("sink_kind"),
        "fn_ea": call.get("fn_ea"),
        "fn": call.get("fn"),
        "conditional": bool(call.get("conditional", False)),
        "artifact_ids": list(artifact_ids),
    }


def assemble_from_parts(call):
    by_role = {}
    for s in call.get("slices", []):
        if s.get("relevance") == "evidenced" and s.get("role") in ("scheme", "host", "path"):
            if s["role"] not in by_role:
                by_role[s["role"]] = s

    if "scheme" not in by_role or "host" not in by_role:
        return None

    scheme = by_role["scheme"]["text"].lower()
    host = by_role["host"]["text"].lower()
    art_ids = [by_role["scheme"].get("artifact_id"), by_role["host"].get("artifact_id")]
    enc = by_role["scheme"].get("encoding", "utf-8")

    if "path" in by_role:
        path_text = by_role["path"]["text"]
        art_ids.append(by_role["path"].get("artifact_id"))
        raw = scheme + "://" + host + path_text
        u = urlsplit(raw)
        parsed = {
            "raw": raw,
            "uri": quote(raw, safe=URI_SAFE),
            "scheme": scheme,
            "host": host,
            "port": u.port,
            "path": u.path or "/",
            "query": u.query,
            "fragment": u.fragment,
        }
        return build_channel(
            call, parsed, "complete",
            "ordered component roles within one call",
            art_ids, enc,
        )

    missing = []
    for m in call.get("missing_roles", []):
        missing.append(m["role"])
    if not missing:
        missing = ["path"]

    raw = scheme + "://" + host + "/{unknown}"
    parsed = {
        "raw": raw,
        "uri": raw,
        "scheme": scheme,
        "host": host,
        "port": None,
        "path": "/{unknown}",
        "query": "",
        "fragment": "",
    }
    return build_channel(
        call, parsed, "partial",
        "ordered component roles within one call; missing " + ", ".join(missing),
        art_ids, enc, missing_roles=missing,
    )


def assemble_report(data, assemble_parts=True):
    # print(bool(data.get("context", True)))
    channels_by_key = {}

    def add_channel(ch):
        key = (ch["raw"], ch["site"], ch["callee"], ch["status"])
        if key not in channels_by_key:
            channels_by_key[key] = ch
        elif channels_by_key[key]["conditional"] and not ch["conditional"]:
            channels_by_key[key]["conditional"] = False

    for call in data.get("calls", []):
        if assemble_parts:
            part_ch = assemble_from_parts(call)
            if part_ch is not None:
                add_channel(part_ch)
                continue

        for s in call.get("slices", []):
            parsed = s.get("parsed")
            if parsed is None:
                continue
            rel = s.get("relevance")
            if rel == "irrelevant":
                continue

            art_ids = [s.get("artifact_id")] if s.get("artifact_id") else []
            enc = s.get("encoding", "utf-8")

            if rel == "evidenced" and s.get("role") == "url":
                status = "complete"
                assoc = "evidenced url argument at explicit sink"
            elif not bool(data.get("context", True)):
                status = "complete"
                assoc = "lexical uri assumption; context ablated"
            elif call.get("sink_kind") == "memory_copy":
                status = "ambiguous"
                assoc = "uri at memory copy; destination sink unknown"
            else:
                status = "ambiguous"
                assoc = "uri at untyped call; network role unproven"

            add_channel(build_channel(call, parsed, status, assoc, art_ids, enc))

    channels = []
    status_counts = Counter()
    for idx, ch in enumerate(channels_by_key.values(), 1):
        ch["id"] = "CH" + str(idx)
        channels.append(ch)
        status_counts[ch["status"]] += 1

    return {
        "schema": 1,
        "stage": "channel_assembly",
        "context": bool(data.get("context", True)),
        "assembler": assemble_parts,
        "summary": {
            "channels": len(channels),
            "by_status": dict(status_counts),
        },
        "channels": channels,
        "warnings": data.get("warnings", {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path)
    parser.add_argument("dst", type=Path)
    parser.add_argument("--no-assembler", action="store_true")
    args = parser.parse_args()

    with open(args.src, "r", encoding="utf-8") as f:
        data = json.load(f)

    result = assemble_report(data, assemble_parts=not args.no_assembler)

    with open(args.dst, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(json.dumps(result["summary"]))


if __name__ == "__main__":
    main()

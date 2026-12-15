"""
assemble complete, partial, or ambiguous communication channels from classify_roles.py output
"""

import argparse
import json
from collections import defaultdict
from pathlib import Path
from urllib.parse import quote, urlsplit


URI_SAFE = ":/?&=+%#[]!$'()*,;@~" # see llm usage 14.12.2026 / ~17:00


def assemble_report(data):
    channels = []
    # collect evidenced component slices per function
    fn_parts = defaultdict(lambda: {"scheme": [], "host": [], "path": []})

    for call in data.get("calls", []):
        fn_ea = call.get("fn_ea")
        for s in call.get("slices", []):
            role = s.get("role")
            rel = s.get("relevance")
            if rel == "evidenced" and role in ("scheme", "host", "path"):
                fn_parts[fn_ea][role].append((call, s))
                continue

            parsed = s.get("parsed")
            if parsed is None or rel == "irrelevant":
                continue

            if rel == "evidenced" and role == "url":
                status, assoc = "complete", "evidenced url argument"
            else:
                status, assoc = "ambiguous", "uri at untyped call"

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
                "fn_ea": fn_ea,
            })

    seen = set()
    for fn_ea, parts in fn_parts.items():
        if not (parts["scheme"] and parts["host"] and parts["path"]):
            continue
        for c_s, s_slice in parts["scheme"]:
            for _, h_slice in parts["host"]:
                for _, p_slice in parts["path"]:
                    scheme = s_slice["text"].lower()
                    host = h_slice["text"].lower()
                    raw = scheme + "://" + host + p_slice["text"]
                    key = (fn_ea, raw)
                    if key in seen:
                        continue
                    seen.add(key)
                    u = urlsplit(raw)
                    channels.append({
                        "id": "CH" + str(len(channels) + 1),
                        "raw": raw,
                        "uri": quote(raw, safe=URI_SAFE),
                        "scheme": scheme,
                        "host": host,
                        "port": u.port,
                        "path": u.path or "/",
                        "query": u.query,
                        "fragment": u.fragment,
                        "encoding": s_slice.get("encoding", "utf-8"),
                        "status": "complete",
                        "association": "",
                        "site": c_s.get("site"),
                        "callee": c_s.get("callee"),
                        "fn_ea": fn_ea,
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

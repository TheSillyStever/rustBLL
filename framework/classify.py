"""
classify syntactic forms and semantic roles for slices/calls from extract_slices.py
"""

import argparse
import json
from pathlib import Path


SINKS = {
    "fixture_http": ("http_request", {0: "url"}),
    "fixture_http_request": ("http_request", {0: "url"}),
    "fixture_wide": ("http_request", {0: "url"}),
    "fixture_parts": ("parts_config", {0: "scheme", 2: "host", 4: "path"}),
    "fixture_log": ("log", {0: "log"}),
}


def looks_like_uri(text):
    return isinstance(text, str) and text.lower().startswith(("http://", "https://"))


def classify_use(callee, arg_idx, text):
    if callee in SINKS:
        sink_kind, slots = SINKS[callee]
        if arg_idx not in slots:
            return "unresolved", "unresolved", "unresolved"
        role = slots[arg_idx]
        if sink_kind == "log":
            return role, "irrelevant", "high"
        return role, "evidenced", "high"
    if looks_like_uri(text):
        return "uri", "plausible", "unresolved"
    return "unresolved", "unresolved", "unresolved"


def classify_report(data):
    calls_out = []
    for call in data.get("calls", []):
        callee = call.get("callee", "indirect")
        sink_kind = SINKS[callee][0] if callee in SINKS else "unknown"
        slices_out = []
        for s in call.get("slices", []):
            text = s.get("text", "")
            role, rel, conf = classify_use(callee, s.get("arg"), text)
            slices_out.append(dict(
                s,
                form="uri" if looks_like_uri(text) else "text",
                role=role,
                relevance=rel,
                confidence=conf,
            ))
        calls_out.append(dict(call, sink_kind=sink_kind, determinacy="unresolved", slices=slices_out, missing_roles=[]))

    artifacts_out = []
    relevant_out = []
    relevant_seen = set()

    for art in data.get("artifacts", []):
        text = art.get("text", "")
        is_uri = looks_like_uri(text)

        if is_uri:
            role, rel, conf = ("uri", "plausible", "unresolved")
        else:
            role, rel, conf = ("unresolved", "unresolved", "unresolved")
        for u in art.get("uses", []):
            if u.get("kind") == "call":
                role, rel, conf = classify_use(u.get("callee", "indirect"), u.get("arg"), text)

        if rel == "evidenced" and (text, role) not in relevant_seen:
            relevant_seen.add((text, role))
            relevant_out.append({"artifact_id": art["id"], "value": text, "role": role})

        artifacts_out.append(dict(
            art,
            form="uri" if is_uri else "text",
            role=role,
            relevance=rel,
            confidence=conf,
        ))

    return {
        "schema": 1,
        "stage": "semantic_classification",
        "context": True,
        "relevant": relevant_out,
        "artifacts": artifacts_out,
        "calls": calls_out,
        "warnings": data.get("warnings", {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path)
    parser.add_argument("dst", type=Path)
    args = parser.parse_args()
    data = json.loads(args.src.read_text(encoding="utf-8"))
    result = classify_report(data)
    args.dst.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()

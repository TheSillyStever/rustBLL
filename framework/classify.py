"""
classify syntactic forms and semantic roles for slices/calls from extract_slices.py
"""

import argparse
import json
from pathlib import Path


def classify_report(data):
    artifacts_out = []
    relevant_out = []
    relevant_seen = set()

    for art in data.get("artifacts", []):
        text = art.get("text", "")
        is_http = text.lower().startswith(("http://", "https://"))

        if is_http:
            form, role, rel, conf = "uri", "url", "evidenced", "high"
            if (text, role) not in relevant_seen:
                relevant_seen.add((text, role))
                relevant_out.append({"artifact_id": art["id"], "value": text, "role": role})
        else:
            form, role, rel, conf = "text", "unresolved", "unresolved", "unresolved"

        art_out = dict(art, form=form, role=role, relevance=rel, confidence=conf)
        artifacts_out.append(art_out)

    calls_out = []
    for call in data.get("calls", []):
        slices_out = []
        for s in call.get("slices", []):
            is_http = s.get("text", "").lower().startswith(("http://", "https://"))
            if is_http:
                slices_out.append(dict(s, form="uri", role="url", relevance="evidenced", confidence="high"))
            else:
                slices_out.append(dict(s, form="text", role="unresolved", relevance="unresolved", confidence="unresolved"))
        calls_out.append(dict(call, slices=slices_out, missing_roles=[]))

    return {
        "schema": 1,
        "stage": "semantic_classification",
        "context": False,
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

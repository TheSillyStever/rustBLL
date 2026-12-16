"""
classify syntactic forms and semantic roles for slices/calls from extract_slices.py
"""

import argparse
import json
from pathlib import Path
import ipaddress
import re
from urllib.parse import quote, urlsplit, urlunsplit
from collections import Counter


SINKS = {
    "fixture_http": ("http_request", {0: "url"}),
    "fixture_http_request": ("http_request", {0: "url"}),
    "fixture_wide": ("http_request", {0: "url"}),
    "fixture_parts": ("parts_config", {0: "scheme", 2: "host", 4: "path"}),
    "fixture_log": ("log", {0: "log"}),
}

COPY_CALLEES = {"memcpy", "qmemcpy", "memmove"}
RELEVANCE_RANK = {"evidenced": 3, "plausible": 2, "irrelevant": 1, "unresolved": 0}
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$") # see llm usage 14.12.2026 / ~17:00
BAD_URL_RE = re.compile(r"[\s\x00-\x1f\x7f<>\"'`\\]")
URI_SAFE = ":/?&=+%#[]!$'()*,;@~"

def parse_uri(text):
    if not isinstance(text, str) or BAD_URL_RE.search(text):
        return None
    if not text.lower().startswith(("http://", "https://")):
        return None
    try:
        u = urlsplit(text)
        port = u.port
    except ValueError:
        return None
    if u.username is not None or u.password is not None or not valid_host(u.hostname):
        return None

    scheme = u.scheme.lower()
    host = u.hostname.lower()
    if ":" in host:
        authority = "[" + host + "]"
    else:
        authority = host
    if port is not None:
        authority = authority + ":" + str(port)
    raw = urlunsplit((scheme, authority, u.path, u.query, u.fragment))
    return {
        "raw": raw,
        "uri": quote(raw, safe=URI_SAFE),
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": u.path or "/",
        "query": u.query,
        "fragment": u.fragment,
    }

def valid_host(text):
    if not isinstance(text, str) or not text or len(text) > 253 or not text.isascii():
        return False
    h = text.lower()
    if h == "localhost":
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    if "." not in h:
        return False
    labels = h.split(".")
    for label in labels:
        if not DNS_LABEL_RE.fullmatch(label):
            return False
    tld = labels[-1]
    return len(tld) >= 2 and (tld.isalpha() or tld.startswith("xn--"))



def valid_slot(role, text, parsed):
    if role == "log":
        return True
    if role == "url":
        return parsed is not None
    if role == "scheme":
        return isinstance(text, str) and text.lower() in ("http", "https")
    if role == "host":
        return valid_host(text)
    if role == "path":
        return isinstance(text, str) and text.startswith("/") and not BAD_URL_RE.search(text)
    return False


def dedup_calls(calls):
    by_key = {}
    id_map = {}

    for call in calls:
        sig = tuple((s.get("arg"), s.get("text"), s.get("encoding")) for s in call.get("slices", []))
        key = (call.get("site"), call.get("callee"), sig, tuple(call.get("unresolved_args", [])))
        if key not in by_key:
            by_key[key] = dict(call)
            id_map[call["id"]] = call["id"]
        else:
            existing = by_key[key]
            id_map[call["id"]] = existing["id"]
            if existing.get("conditional") and not call.get("conditional"):
                existing["conditional"] = False

    return list(by_key.values()), id_map


def classify_use(callee, arg_idx, text, parsed, use_context):
    if use_context and callee in SINKS:
        sink_kind, slots = SINKS[callee]
        if arg_idx not in slots:
            return "unresolved", "unresolved", "unresolved", "arg outside contract for " + callee
        role = slots[arg_idx]
        if sink_kind == "log":
            return role, "irrelevant", "high", "explicit logging sink " + callee
        if valid_slot(role, text, parsed):
            return role, "evidenced", "high", "validated " + role + " at " + callee
        return role, "plausible", "low", "invalid " + role + " syntax at " + callee
    if parsed is not None:
        if not use_context:
            return "uri", "plausible", "unresolved", "context disabled; syntactic uri only"
        if callee in COPY_CALLEES:
            return "uri", "plausible", "unresolved", "uri copied by " + callee + "; sink unknown"
        return "uri", "plausible", "unresolved", "uri at untyped callee " + callee
    return "unresolved", "unresolved", "unresolved", "no matching sink contract"


def rollup_uses(uses, parsed, use_context):
    if not uses:
        if parsed is not None:
            if not use_context:
                why = "context disabled; syntactic uri"
            else:
                why = "uri without call site"
            return "uri", ["uri"], "plausible", "unresolved", why
        return "unresolved", [], "unresolved", "unresolved", "no call-site context"
    top = uses[0]
    roles = []
    for u in uses:
        if u["role"] != "unresolved" and u["role"] not in roles:
            roles.append(u["role"])
        if RELEVANCE_RANK[u["relevance"]] > RELEVANCE_RANK[top["relevance"]]:
            top = u
    return top["role"], roles, top["relevance"], top["confidence"], top["reason"]


def classify_report(data, use_context=True):
    raw_artifacts = data.get("artifacts", [])
    raw_calls = data.get("calls", [])

    parsed_by_art = {}
    for art in raw_artifacts:
        parsed_by_art[art["id"]] = parse_uri(art.get("text", ""))

    unique_calls, id_map = dedup_calls(raw_calls)
    calls_out = []
    sink_counts = Counter()
    for call in unique_calls:
        callee = call.get("callee", "indirect")
        if use_context and callee in SINKS:
            sink_kind, slots = SINKS[callee]
        elif callee in COPY_CALLEES:
            sink_kind, slots = "memory_copy", None
        else:
            sink_kind, slots = "unknown", None
        sink_counts[sink_kind] += 1

        slices_out = []
        present = set()
        for s in call.get("slices", []):
            text = s.get("text", "")
            art_id = s.get("artifact_id")
            if art_id in parsed_by_art:
                parsed = parsed_by_art[art_id]
            else:
                parsed = parse_uri(text)
            role, rel, conf, reason = classify_use(callee, s.get("arg"), text, parsed, use_context)
            present.add(s.get("arg"))
            if parsed:
                form = "uri"
            else:
                form = "text"
            entry = dict(s, form=form, role=role, relevance=rel, confidence=conf, reason=reason)
            if parsed is not None:
                entry["parsed"] = parsed
            slices_out.append(entry)

        missing = []
        unres = set(call.get("unresolved_args", []))
        if slots is not None:
            for arg_idx, role in slots.items():
                if arg_idx not in present:
                    if arg_idx in unres or (arg_idx + 1) in unres:
                        why = "unresolved_argument"
                    else:
                        why = "missing_slice"
                    missing.append({"role": role, "arg": arg_idx, "reason": why})

        if slots is not None:
            if not missing:
                det = "complete"
            elif slices_out:
                det = "partial"
            else:
                det = "unresolved"
        else:
            if any(s["relevance"] == "plausible" for s in slices_out):
                det = "ambiguous"
            else:
                det = "unresolved"

        calls_out.append(dict(call, sink_kind=sink_kind, determinacy=det, slices=slices_out, missing_roles=missing))

    artifacts_out = []
    relevant_out = []
    relevant_seen = set()
    role_counts = Counter()
    rel_counts = Counter()

    for art in raw_artifacts:
        text = art.get("text", "")
        parsed = parsed_by_art[art["id"]]

        seen_uses = {}
        for u in art.get("uses", []):
            kind = u.get("kind", "unknown")
            u_out = dict(u)
            if kind == "call":
                cid = id_map.get(u.get("call_id"), u.get("call_id"))
                u_key = ("call", u.get("site"), u.get("callee"), u.get("arg"), cid)
                role, rel, conf, reason = classify_use(u.get("callee", "indirect"), u.get("arg"), text, parsed, use_context)
                u_out["call_id"] = cid
            else:
                u_key = (kind, u.get("site"), u.get("fn_ea"))
                if parsed is not None:
                    role, rel, conf, reason = "uri", "plausible", "unresolved", "uri in " + kind + " without call sink"
                else:
                    role, rel, conf, reason = "unresolved", "unresolved", "unresolved", "no call-site contract"
            u_out.update(role=role, relevance=rel, confidence=conf, reason=reason)
            if u_key not in seen_uses:
                seen_uses[u_key] = u_out
            elif seen_uses[u_key].get("conditional") and not u_out.get("conditional"):
                seen_uses[u_key]["conditional"] = False

        uses_out = list(seen_uses.values())
        for u_item in uses_out:
            if u_item["relevance"] == "evidenced":
                r_key = (text, u_item["role"])
                if r_key not in relevant_seen:
                    relevant_seen.add(r_key)
                    relevant_out.append({
                        "artifact_id": art["id"],
                        "value": text,
                        "role": u_item["role"],
                        "encoding": art.get("encoding", "utf-8"),
                        "site": u_item.get("site"),
                        "callee": u_item.get("callee"),
                    })

        top_role, roles, top_rel, top_conf, top_reason = rollup_uses(uses_out, parsed, use_context)
        role_counts[top_role] += 1
        rel_counts[top_rel] += 1

        art_out = dict(
            art,
            determinacy="complete" if art.get("exact") else "ambiguous",
            form="uri" if parsed else "text",
            role=top_role,
            roles=roles,
            relevance=top_rel,
            confidence=top_conf,
            reason=top_reason,
            uses=uses_out,
        )
        if parsed is not None:
            art_out["parsed"] = parsed
        artifacts_out.append(art_out)

    return {
        "schema": 1,
        "stage": "semantic_classification",
        "context": use_context,
        "summary": {
            "artifacts": len(artifacts_out),
            "calls_in": len(raw_calls),
            "calls_dedup": len(calls_out),
            "relevant": len(relevant_out),
            "by_role": dict(role_counts),
            "by_relevance": dict(rel_counts),
            "by_sink_kind": dict(sink_counts),
        },
        "relevant": relevant_out,
        "artifacts": artifacts_out,
        "calls": calls_out,
        "warnings": data.get("warnings", {}),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("src", type=Path)
    parser.add_argument("dst", type=Path)
    parser.add_argument("--no-context", action="store_true")
    args = parser.parse_args()

    with open(args.src, "r", encoding="utf-8") as f:
        data = json.load(f)

    result = classify_report(data, use_context=not args.no_context)

    with open(args.dst, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)

    print(json.dumps(result["summary"]))


if __name__ == "__main__":
    main()

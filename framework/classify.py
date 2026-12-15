"""
classify syntactic forms and semantic roles for slices/calls from extract_slices.py
"""

import argparse
import json
from pathlib import Path
import ipaddress
import re
from urllib.parse import quote, urlsplit, urlunsplit


SINKS = {
    "fixture_http": ("http_request", {0: "url"}),
    "fixture_http_request": ("http_request", {0: "url"}),
    "fixture_wide": ("http_request", {0: "url"}),
    "fixture_parts": ("parts_config", {0: "scheme", 2: "host", 4: "path"}),
    "fixture_log": ("log", {0: "log"}),
}

RELEVANCE_RANK = {"evidenced": 3, "plausible": 2, "irrelevant": 1, "unresolved": 0}
DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$") # see llm usage 14.12.2026 / ~17:00
BAD_URL_RE = re.compile(r"[\s\x00-\x1f\x7f<>\"'`\\]")
URI_SAFE = ":/?&=+%#[]!$'()*,;@~"

def looks_like_uri(text):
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


def classify_use(callee, arg_idx, text, parsed):
    if callee in SINKS:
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
        return "uri", "plausible", "unresolved", "uri at untyped callee " + callee
    return "unresolved", "unresolved", "unresolved", "no matching sink contract"


def rollup_uses(uses, parsed):
    if not uses:
        if parsed is not None:
            return "uri", ["uri"], "plausible", "unresolved", "uri without call site"
        return "unresolved", [], "unresolved", "unresolved", "no call-site context"
    top = uses[0]
    roles = []
    for u in uses:
        if u["role"] != "unresolved" and u["role"] not in roles:
            roles.append(u["role"])
        if RELEVANCE_RANK[u["relevance"]] > RELEVANCE_RANK[top["relevance"]]:
            top = u
    return top["role"], roles, top["relevance"], top["confidence"], top["reason"]


def classify_report(data):
    raw_artifacts = data.get("artifacts", [])

    parsed_by_art = {}
    for art in raw_artifacts:
        parsed_by_art[art["id"]] = looks_like_uri(art.get("text", ""))

    calls_out = []
    for call in data.get("calls", []):
        callee = call.get("callee", "indirect")
        if callee in SINKS:
            sink_kind = SINKS[callee][0]
        else:
            sink_kind = "unknown"
        slices_out = []
        for s in call.get("slices", []):
            text = s.get("text", "")
            art_id = s.get("artifact_id")
            if art_id in parsed_by_art:
                parsed = parsed_by_art[art_id]
            else:
                parsed = looks_like_uri(text)
            role, rel, conf, reason = classify_use(callee, s.get("arg"), text, parsed)
            if parsed:
                form = "uri"
            else:
                form = "text"
            entry = dict(s, form=form, role=role, relevance=rel, confidence=conf, reason=reason)
            if parsed is not None:
                entry["parsed"] = parsed
            slices_out.append(entry)
        calls_out.append(dict(call, sink_kind=sink_kind, determinacy="unresolved", slices=slices_out, missing_roles=[]))

    artifacts_out = []
    relevant_out = []
    relevant_seen = set()

    for art in raw_artifacts:
        text = art.get("text", "")
        parsed = parsed_by_art[art["id"]]
        uses_out = []
        for u in art.get("uses", []):
            u_out = dict(u)
            if u.get("kind") == "call":
                role, rel, conf, reason = classify_use(u.get("callee", "indirect"), u.get("arg"), text, parsed)
            else:
                if parsed is not None:
                    role, rel, conf, reason = "uri", "plausible", "unresolved", "uri without call sink"
                else:
                    role, rel, conf, reason = "unresolved", "unresolved", "unresolved", "no call-site contract"
            u_out.update(role=role, relevance=rel, confidence=conf, reason=reason)
            uses_out.append(u_out)
            if rel == "evidenced" and (text, role) not in relevant_seen:
                relevant_seen.add((text, role))
                relevant_out.append({"artifact_id": art["id"], "value": text, "role": role})

        top_role, roles, top_rel, top_conf, top_reason = rollup_uses(uses_out, parsed)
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

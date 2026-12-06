"""
recovers static slices, evaluates ASTs for call arguments/stack slices/obfstr loops, and merges IDA strings
"""

import json
import sys
from pathlib import Path
import bisect
import ctypes

def dbg(o):
    if 0 == 0:
        print("[DBG] " + str(o))


def get_text(raw):
    if not raw or not (2 <= len(raw) <= 999):
        return None
    try:
        s = raw.decode("utf-8")
        for c in s:
            if not (c.isprintable()) and (c not in "\r\n\t"):
                break
        else:
            return s
    except Exception as e:
        dbg(e)
        return None
    return None


class Folder:
    """
    walk exported JSON AST dicts without ida and simulates a virtual stack frame
    """
    def __init__(self, segs, fn):
        self.segs = segs
        self.body = fn["body"]
        self.calls = []

    def where(self, e):
        if e["op"] == "obj":
            return e["addr"]
        if e["op"] == "ptr":
            return self.value(e["x"])
        if e["op"] == "idx":
            base = self.value(e["x"])
            idex = self.value(e["y"])
            if base is not None and idex is not None:
                return base + idex * e["size"]
        return None

    def value(self, e):
        op = e["op"]
        if op == "num":
            return e["value"]
        if op == "obj": # ???
            return self.where(e)
        if op == "var":
            # bro wtf
            # dbg("tung")
            pass
        if op == "ref":
            return self.where(e["x"])
        if op == "cast":
            val = self.value(e["x"])
            if val is not None and 0 < e["size"] <= 8:
                return val & ((1 << (8 * e["size"])) - 1) # https://share.gemini.google/YbNDuHOcEkvo
        if op in ("add", "sub"):
            base = self.value(e["x"])
            offset = self.value(e["y"])
            if base is not None and offset is not None:
                if op == "add":
                    return base + offset
                else:
                    return base - offset
            else: # required check, otherwise TypeError: unsupported operand type(s) for -: 'NoneType' and 'int'
                dbg("unskibidi")
        if op == "asg":
            # TODO
            pass
            # self.value(e["y"])
        if op == "call":
            self.call(e)
        return None

    def call(self, e):
        args = []
        for arg in e["args"]:
            args.append(self.value(arg))

        slices = []
        for i in range(len(args) - 1):
            ptr = args[i]
            leng = args[i + 1]
            if ptr is None or leng is None or not (2 <= leng <= 999):
                continue

            for start, data, _ in self.segs:
                if start <= ptr and ptr + leng <= start + len(data):
                    offset = ptr - start
                    text = get_text(data[offset:offset + leng])
                    if text is not None:
                        slices.append({
                            "ptr": ptr,
                            "text": text,
                            "len": leng,
                            "site": e["ea"],
                            "recovery": "call_argument",
                            "callee": e["callee"],
                            "arg": i
                        })
                    break
                # else:
                #     dbg("OUTSIDE")

        if slices:
            self.calls.append(slices)

    def stmt(self, s):
        op = s["op"]
        if op == "block":
            for child in s["body"]:
                if not self.stmt(child):
                    return False
            return True
        if op == "expr":
            self.value(s["expr"])
            return True
        if op == "return" and "expr" in s:
            self.value(s["expr"])
        dbg("unknown: " + op)
        return op == "empty"

    def run(self):
        self.stmt(self.body)
        return self.calls


def main(src, dst):
    print("start")

    rec = []
    seen1 = []
    seen2 = []

    with open(src, "r", encoding="utf-8") as f:
        facts = json.load(f)


    dbg("static slices in non executing segments")
    segs = []
    for s in facts["segments"]:
        segs.append((s["start"], bytes.fromhex(s["data"]), s["exec"]))
    for start_ea, data, is_exec in segs:
        if is_exec:  # would be redundant to look through .text
            dbg("exec seg")
            continue

        size = len(data)
        for i in range(0, size - 16 + 1, 8):
            ptr = int.from_bytes(data[i : i + 8], "little")
            leng = int.from_bytes(data[i + 8 : i + 16], "little")

            if not (2 <= leng <= 999):
                continue

            for target_start, target_data, _ in segs:
                if target_start <= ptr and ptr + leng <= target_start + len(target_data):
                    offset = ptr - target_start
                    value = get_text(target_data[offset:offset + leng])
                    if value is not None:
                        key = (ptr, value)

                        if key not in seen1:
                            seen1.append(key)

                            rec.append({
                                "ptr": ptr,
                                "text": value,
                                "len": leng,
                                "site": start_ea + i,
                                "recovery": "data_segment"
                            })

                    break

    dbg("eval funcs for constant call args...")
    call_id = 0
    for fn_ea, fn in facts["functions"].items():
        folder = Folder(segs, fn)
        for slices in folder.run():
            call_id += 1
            for r in slices:
                key = (fn_ea, r["site"], r["arg"], r["ptr"], r["len"])
                if key not in seen2:
                    seen2.append(key)
                    r["call_id"] = f"C{call_id}"
                    r["fn"] = fn["name"]
                    r["fn_ea"] = fn_ea
                    rec.append(r)

    dbg("filter and merge baseline ida strings...")
    spans = []
    for r in rec:
        lo = r["ptr"]
        hi = r["ptr"] + r["len"]

        spans.append((lo, hi))
    spans.sort()
    starts = []
    for lo, hi in spans:
        starts.append(lo)

    for s in facts["ida_strings"]:
        start = s["ptr"]
        end = start + s["len"]
        first = bisect.bisect_left(starts, start - 999)
        last = bisect.bisect_left(starts, end)

        # shared bytes counted once (e.g when two recovered slices overlap)
        covered = 0
        covered_until = start
        for lo, hi in spans[first:last]:
            lo = max(lo, covered_until)
            hi = min(hi, end)
            if lo < hi:
                covered += hi - lo
                covered_until = hi

        # TODO a better way than keepin candidates if exact slices cover less than half of it?
        if covered * 2 < s["len"]:
            rec.append({
                "ptr": start,
                "text": s["text"],
                "len": s["len"],
                "recovery": "ida_string"
            })

    #dbg(rec)
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)

    print("done")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

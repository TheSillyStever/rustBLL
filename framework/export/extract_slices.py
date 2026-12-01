"""
recovers static slices, evaluates ASTs for call arguments/stack slices/obfstr loops, and merges IDA strings
"""

import json
import sys
from pathlib import Path
import bisect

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
    walk exported JSON AST dicts offline and simulates a flat virtual stack frame
    """
    pass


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

    #dbg("eval funcs for call args, stack slices, and decoded strs...")
    #TODO run folder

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
            dbg("tung!")
            rec.append({
                "ptr": start,
                "text": s["text"],
                "len": s["len"],
                "recovery": "ida_string"
            })

    #dbg(rec)
    # with open(dst, "w", encoding="utf-8") as f:
    #     json.dump(rec, f, indent=2, ensure_ascii=False)

    print("done")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

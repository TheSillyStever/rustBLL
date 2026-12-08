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


MAX_LEN = 999

LIT = 0x6000_0000_0000_0000
LIT_END = 0x6001_0000_0000_0000
STACK = 0x7000_0000_0000_0000
STACK_END = 0x7001_0000_0000_0000

TUNGTUNG = {
    "mul": lambda a, b: a * b,
    "xor": lambda a, b: a ^ b,
    "band": lambda a, b: a & b,
    "bor": lambda a, b: a | b,
    "shl": lambda a, b: a << (b & 63),
    "ushr": lambda a, b: a >> (b & 63),
    "udiv": lambda a, b: a // b if b else None,
    "umod": lambda a, b: a % b if b else None,
    "eq": lambda a, b: int(a == b),
    "ne": lambda a, b: int(a != b),
    "ult": lambda a, b: int(a < b),
    "ule": lambda a, b: int(a <= b),
    "ugt": lambda a, b: int(a > b),
    "uge": lambda a, b: int(a >= b),
}

TUNGSIGNED = {"slt": "ult", "sle": "ule", "sgt": "ugt", "sge": "uge", "sshr": "ushr"}


def get_text(raw):
    if not raw or not (2 <= len(raw) <= MAX_LEN):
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


def is_virtual_ptr(v):
    if not isinstance(v, int):
        return False
    elif (LIT <= v < LIT_END) or (STACK <= v < STACK_END):
        return True
    else:
        return False


def mask(v, size):
    if size >= 4 and is_virtual_ptr(v):
        return v
    if isinstance(v, int) and 0 < size <= 8:
        return v % (256 ** size)
    return v


def to_signed(v, size):
    if size <= 0:
        return v
    w = v % (256 ** size)
    return int.from_bytes(w.to_bytes(size, "big"), "big", signed=True)


class Folder:
    """
    walk exported JSON AST dicts without ida and simulates a virtual stack frame
    """
    frames = 0
    def __init__(self, segs, fn):
        self.segs = segs
        self.lvars = fn["lvars"]
        self.body = fn["body"]
        self.calls = []
        self.stack_slices = []

        Folder.frames += 1
        self.frame_id = Folder.frames
        self.base = STACK + self.frame_id * 0x100_0000 # each 16 mb
        self.mem = {}
        self.lit_bytes = bytearray()
        self.lit_cache = {}

    def intern_lit(self, s):
        if s in self.lit_cache:
            return self.lit_cache[s]
        addr = LIT + len(self.lit_bytes)
        self.lit_bytes.extend(s.encode("utf-8", errors="replace") + b"\x00")
        self.lit_cache[s] = addr
        return addr

    def home(self, idx):
        if idx < len(self.lvars):
            lv = self.lvars[idx]
        else:
            lv = {}
            dbg("alert")
        if lv.get("stkoff") is not None:
            return self.base + lv["stkoff"]
        return self.base + 0x800000 + idx * 16

    def read_bytes(self, addr, n):
        if not (isinstance(addr, int) and isinstance(n, int) and 0 < n <= 4096):
            return None
        if STACK <= addr < STACK_END:
            raw = []
            for i in range(n):
                raw.append(self.mem.get(addr + i))
            isvalid = True
            for j in raw:
                if j is None:
                    isvalid = False
                    break
            if isvalid:
                return bytes(raw)
            else:
                return None
        if LIT <= addr < LIT_END:
            off = addr - LIT
            if off + n <= len(self.lit_bytes):
                return bytes(self.lit_bytes[off : off + n])
            return None
        for start, data, _ in self.segs:
            if start <= addr and addr + n <= start + len(data):
                return data[addr - start : addr - start + n]
        return None

    def load(self, addr, size):
        if 0 < size <= 8:
            raw = self.read_bytes(addr, size)
            if raw:
                return int.from_bytes(raw, "little")
        else:
            dbg(size)
        return None

    def store(self, addr, val, size):
        if not (isinstance(addr, int) and STACK <= addr < STACK_END and 0 < size <= 4096):
            return
        for i in range(size):
            if isinstance(val, int) and size <= 8:
                self.mem[addr + i] = (val >> (8 * i)) & 0xFF
            else:
                self.mem.pop(addr + i, None)

    def copy(self, dst, src, n):
        if not (isinstance(dst, int) and STACK <= dst < STACK_END and isinstance(src, int) and isinstance(n, int) and 0 < n <= 4096):
            return
        buf = []
        for i in range(n):
            buf.append(self.read_bytes(src + i, 1))
        for i, b in enumerate(buf):
            if b:
                self.mem[dst + i] = b[0]
            else:
                self.mem.pop(dst + i, None)

    def where(self, e):
        op = e["op"]
        if op == "var":
            return self.home(e["var"])
        if op == "obj":
            return e["addr"]
        if op == "ptr":
            return self.value(e["x"])
        if op == "cast":
            return self.where(e["x"])
        if op == "idx":
            base, i = self.value(e["x"]), self.value(e["y"])
            if isinstance(base, int) and isinstance(i, int):
                return base + i * e["size"]
            return None
        if op in ("memref", "memptr"):
            dbg("not implemented")
        return None

    def value(self, e, load_sz=None):
        op, size = e["op"], e.get("size", 0)

        if op == "num":
            return e["value"]
        if op == "str":
            return self.intern_lit(e.get("text", ""))
        if op in ("var", "obj", "ptr", "idx", "memref", "memptr"):
            loc = self.where(e)
            is_arr = e.get("array") or (op == "var" and e["var"] < len(self.lvars) and self.lvars[e["var"]]["width"] > 8)
            if (is_arr or size == 0 or size > 8) and not load_sz:
                return loc
            return self.load(loc, load_sz or size)
        if op == "ref":
            return self.where(e["x"])
        if op == "cast":
            return mask(self.value(e["x"]), size)
        if op == "comma":
            self.value(e["x"])
            return self.value(e["y"])
        if op == "tern":
            c = self.value(e["x"])
            if c is None:
                return None
            if c:
                return self.value(e["y"])
            return self.value(e["z"])
        if op == "asg":
            sz = e["x"].get("size") or size
            rhs_sz = e["y"].get("size", 0)
            if sz > 0 and sz < rhs_sz:
                target_sz = sz
            else:
                target_sz = None
            v = self.value(e["y"], target_sz)
            return self.assign(e["x"], v, sz, e["ea"])
        if op.startswith("asg"):
            if "x" not in e or "y" not in e:
                return None
            return self.assign(e["x"], self.binary(op[3:], self.value(e["x"]), self.value(e["y"]), e), size, e.get("ea"))
        if op in ("preinc", "postinc", "predec", "postdec"):
            old = self.value(e["x"])
            scale = e.get("scale", 1)
            if "dec" in op:
                step = -scale
            else:
                step = scale
            if is_virtual_ptr(old):
                new = old + step
            elif isinstance(old, int):
                new = mask(old + step, size)
            else:
                new = None
            self.assign(e["x"], new, size, e.get("ea"))
            if op.startswith("post"):
                return old
            return new
        if op in ("neg", "bnot", "lnot"):
            a = self.value(e["x"])
            if not isinstance(a, int):
                return None
            if op == "neg":
                return mask(-a, size)
            if op == "bnot":
                return mask(~a, size)
            return mask(int(not a), size)
        if op == "call":
            return self.call(e)
        if "x" in e and "y" in e:
            return self.binary(op, self.value(e["x"]), self.value(e["y"]), e)
        return None

    def assign(self, lhs, v, size, site=None):
        dst = self.where(lhs)
        if size > 8 and v is not None:
            self.copy(dst, v, size)
            return v

        self.store(dst, v, size)
        if size == 8 and site is not None and isinstance(dst, int) and STACK <= dst < STACK_END:
            for p in (dst - 8, dst):
                ptr, n = self.load(p, 8), self.load(p + 8, 8)
                if not (ptr and n and 2 <= n <= MAX_LEN):
                    continue

                raw = self.read_bytes(ptr, n)
                text = get_text(raw)
                if text is None:
                    continue

                if STACK <= ptr < STACK_END:
                    recovery = "decoded"
                else:
                    recovery = "stack_slice"

                self.stack_slices.append({
                    "ptr": ptr,
                    "text": text,
                    "len": len(raw),
                    "site": site,
                    "recovery": recovery,
                })

        return v

    def binary(self, op, a, b, e):
        if not (isinstance(a, int) and isinstance(b, int)):
            return None
        size = e.get("size", 0)

        if op in ("add", "sub"):
            step = b # * e.get("scale", 1)
            if op == "sub":
                step = -step
            if is_virtual_ptr(a):
                return a + step
            return mask(a + step, size)

        if op in ("sdiv", "smod"):
            xs = e["x"].get("size", 8) or 8
            ys = e["y"].get("size", 8) or 8
            sa, sb = to_signed(a, xs), to_signed(b, ys)
            if sb == 0:
                return None
            q = int(sa / sb)
            if op == "sdiv":
                return mask(q, size)
            return mask(sa - q * sb, size)

        if op in TUNGSIGNED:
            xs = e["x"].get("size", 8) or 8
            if op == "sshr":
                return mask(to_signed(a, xs) >> (b & 63), size)
            ys = e["y"].get("size", 8) or 8
            a, b = to_signed(a, xs), to_signed(b, ys)
            op = TUNGSIGNED[op]

        if op not in TUNGTUNG:
            dbg("not in bin wtf")
            return None
        return mask(TUNGTUNG[op](a, b), size)

    def call(self, e):
        args = []
        for arg in e["args"]:
            args.append(self.value(arg))
        slices = []
        for i in range(len(args) - 1):
            ptr = args[i]
            leng = args[i + 1]
            if not (isinstance(ptr, int) and isinstance(leng, int) and 2 <= leng <= MAX_LEN):
                continue
            raw = self.read_bytes(ptr, leng)
            text = get_text(raw)
            if STACK <= ptr < STACK_END:
                typ = "decoded"
            else:
                typ = "call_argument"
            if text is not None:
                slices.append({
                    "ptr": ptr,
                    "text": text,
                    "len": len(raw),
                    "site": e["ea"],
                    "recovery": typ,
                    "callee": e["callee"],
                    "arg": i,
                })
        if slices:
            self.calls.append(slices)
        # return None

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
        return self.calls, self.stack_slices


def main(src, dst):
    print("start")

    rec = []
    seen1 = set()
    seen2 = set()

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

        for i in range(0, len(data) - 16 + 1, 8):
            ptr = int.from_bytes(data[i : i + 8], "little")
            leng = int.from_bytes(data[i + 8 : i + 16], "little")
            if not (2 <= leng <= MAX_LEN):
                continue

            for target_start, target_data, _ in segs:
                if target_start <= ptr and ptr + leng <= target_start + len(target_data):
                    offset = ptr - target_start
                    value = get_text(target_data[offset:offset + leng])
                    if value is not None:
                        key = (ptr, value)

                        if key not in seen1:
                            seen1.add(key)
                            rec.append({
                                "ptr": ptr,
                                "text": value,
                                "len": leng,
                                "site": start_ea + i,
                                "recovery": "data_segment"
                            })

                    break

    dbg("eval funcs with virtual stack...")
    call_id = 0
    for fn_ea, fn in facts["functions"].items():
        folder = Folder(segs, fn)
        calls, stack_slices = folder.run()
        for r in stack_slices:
            key = (fn_ea, r["site"], "store", r["ptr"], r["len"], r["text"])
            if key not in seen2:
                seen2.add(key)
                r["fn"] = fn["name"]
                r["fn_ea"] = fn_ea
                rec.append(r)
        for slices in calls:
            call_id += 1
            for r in slices:
                key = (fn_ea, r["site"], r["arg"], r["ptr"], r["len"], r["text"])
                if key not in seen2:
                    seen2.add(key)
                    r["call_id"] = f"C{call_id}"
                    r["fn"] = fn["name"]
                    r["fn_ea"] = fn_ea
                    rec.append(r)

    dbg("filter and merge baseline ida strings...")
    spans = []
    for r in rec:
        if is_virtual_ptr(r["ptr"]):
            continue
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
        first = bisect.bisect_left(starts, start - MAX_LEN)
        last = bisect.bisect_left(starts, end)

        covered = 0
        covered_until = start
        for lo, hi in spans[first:last]:
            lo = max(lo, covered_until)
            hi = min(hi, end)
            if lo < hi:
                covered += hi - lo
                covered_until = hi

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

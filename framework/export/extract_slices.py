# pycharm: ignore[SpellCheckingInspection]
"""
recovers static slices, evaluates ASTs for call arguments/stack slices/obfstr loops, and merges IDA strings
"""

import json
import sys
from pathlib import Path
import bisect

from collections import Counter
UNHANDLED = Counter()
def miss(kind, name):
    UNHANDLED[(kind, name)] += 1


def dbg(o):
    if 0 == 0:
        print("[DBG] " + str(o))


MAX_LEN = 999
STEP_BUDGET = 25000
TOTAL_BUDGET = 300000
LOOP_BOUND = 670
UNBOUNDED_BREAK_CAP = 2
INLINE_BUDGET = 5000
class OutOfBudget(Exception):
    pass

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
PART = {"LOBYTE": 0, "LOWORD": 0, "LODWORD": 0, "HIBYTE": 1, "HIWORD": 2, "HIDWORD": 4}
UNIT = {"BYTE": 1, "WORD": 2, "DWORD": 4}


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


def part_offset(name):
    if name in PART:
        return PART[name]
    for unit, width in UNIT.items():
        if name.startswith(unit):
            suffix = name[len(unit):]
            if suffix.isdigit():
                return int(suffix) * width
    return None


def try_utf16_slice(raw, min_chars=4, wide_hint=False):
    if not raw or len(raw) < min_chars * 2 or len(raw) % 2 != 0 or len(raw) > MAX_LEN * 2:
        return None
    if not wide_hint and b"\x00" not in raw:
        return None
    high = raw[1::2] # aka every odd byte which shall be 0x00
    if high.count(0) * 2 < len(high):
        return None
    try:
        s = raw.decode("utf-16-le")
    except Exception as e:
        dbg(e)
        return None
    if s.endswith("\x00"):
        s = s[:-1]
    if len(s) < min_chars:
        return None
    for c in s:
        if not c.isprintable() and c not in "\r\n\t":
            return None
    return s


class Folder:
    """
    walk exported JSON AST dicts without ida and simulates a virtual stack frame
    """
    frames = 0
    calls_seq = 0
    def __init__(self, segs, fn_ea, fn, functions, parent=None, args=()):
        self.segs = segs
        self.fn_ea = fn_ea
        self.fn_name = fn["name"]
        self.functions = functions
        self.lvars = fn["lvars"]
        self.body = fn["body"]
        self.ret = None
        self.early_rets = []
        self.loop_breaks = []
        self.loop_continues = []
        self.steps = 0
        if parent:
            self.budget = INLINE_BUDGET
        else:
            self.budget = STEP_BUDGET

        Folder.frames += 1
        self.frame_id = Folder.frames
        self.base = STACK + self.frame_id * 0x100_0000 # each 16 mb

        if parent:
            self.root = parent.root
            self.depth = parent.depth + 1
            self.conditional = parent.conditional
            self.mem = parent.mem
        else:
            self.root = self
            self.depth = 0
            self.conditional = False
            self.mem = {}
            self.total = 0
            self.observations = []
            self.warnings = set()
            self.frame_owners = {}
            self.frame_vars = {}
            self.lit_bytes = bytearray()
            self.lit_cache = {}

        self.root.frame_owners[self.frame_id] = self.fn_ea
        vars_list = []
        for lv in self.lvars:
            if lv.get("stkoff") is not None and lv.get("width", 0) > 0:
                lo = self.base + lv["stkoff"]
                hi = lo + lv["width"]
                vars_list.append((lo, hi))
        self.root.frame_vars[self.frame_id] = vars_list

        for idx, val in zip(fn["args"], args):
            if idx < len(self.lvars):
                w = self.lvars[idx]["width"]
            else:
                w = 8
            self.store(self.home(idx), val, min(w, 8))

    def intern_lit(self, s):
        if s in self.root.lit_cache:
            return self.root.lit_cache[s]
        addr = LIT + len(self.root.lit_bytes)
        self.root.lit_bytes.extend(s.encode("utf-8", errors="replace") + b"\x00")
        self.root.lit_cache[s] = addr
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
            if off + n <= len(self.root.lit_bytes):
                return bytes(self.root.lit_bytes[off : off + n])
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
            base = self.where(e["x"]) if op == "memref" else self.value(e["x"])
            if isinstance(base, int):
                return base + e["off"]
            return None
        if op == "call" and e.get("args"):
            off = part_offset(e["callee"])
            if off is not None:
                base = self.where(e["args"][0])
                if isinstance(base, int):
                    return base + off
            miss("lhs_macro", e["callee"])
            return None
        miss("where_op", op)
        return None

    def value(self, e, load_sz=None):
        self.steps += 1
        self.root.total += 1
        if self.steps > self.budget or self.root.total > TOTAL_BUDGET:
            raise OutOfBudget()

        op, size = e["op"], e.get("size", 0)

        if op == "num":
            return e["value"]
        if op == "str":
            return self.intern_lit(e.get("text", ""))
        if op in ("var", "obj", "ptr", "idx", "memref", "memptr"):
            loc = self.where(e)
            is_arr = e.get("array") or (op == "var" and e["var"] < len(self.lvars) and self.lvars[e["var"]]["width"] > 8)
            is_obj_ptr = (op == "obj" and e.get("refwidth", 1) <= 0)
            if (is_arr or is_obj_ptr or size == 0 or size > 8) and not load_sz:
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

        if op in ("land", "lor"):
            a = self.value(e["x"])
            if op == "land" and a == 0:
                return 0
            if op == "lor" and isinstance(a, int) and a != 0:
                return 1
            if isinstance(a, int):
                b = self.value(e["y"])
                if isinstance(b, int):
                    return int(bool(b))
                return None

            before = dict(self.mem)
            prev_cond = self.conditional
            self.conditional = True
            try:
                b = self.value(e["y"])
            finally:
                self.conditional = prev_cond

            for k in list(self.mem):
                if before.get(k) != self.mem[k]:
                    del self.mem[k]
            for k, v in before.items():
                if k not in self.mem:
                    self.mem[k] = v

            if op == "land" and b == 0:
                return 0
            if op == "lor" and isinstance(b, int) and b != 0:
                return 1
            return None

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
                self.root.warnings.add("unexported operands " + op)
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
        miss("expr_op", op)
        self.root.warnings.add("unsupported expr " + op)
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

                self._record_slices(site, [{
                    "ptr": ptr,
                    "len": len(raw),
                    "text": text,
                    "encoding": "utf-8",
                }])

        return v

    def binary(self, op, a, b, e):
        if not (isinstance(a, int) and isinstance(b, int)):
            return None
        size = e.get("size", 0)

        if op in ("add", "sub"):
            step = b * e.get("scale", 1)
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
            miss("bin_op", op)
            self.root.warnings.add("unsupported op " + op)
            return None
        return mask(TUNGTUNG[op](a, b), size)

    def _decode_call_slice(self, ptr, count, callee):
        if not (isinstance(ptr, int) and isinstance(count, int) and 2 <= count <= MAX_LEN):
            return None
        # well we try 3 times, as of https://share.gemini.google/qkGL1ISlGl7p
        # 1. normal UTF-8 (count bytes)
        raw = self.read_bytes(ptr, count)
        text = get_text(raw)
        if text is not None:
            return text, "utf-8", len(raw)

        wide_hint = ("wide" in callee.lower()) or callee.endswith("W") # MsgBoxW for example
        if wide_hint:
            min_chars = 2
        else:
            min_chars = 4

        # 2. UTF-16LE where count is number of characters (count * 2 bytes)
        if raw is None or b"\x00" in raw or wide_hint:
            raw2 = self.read_bytes(ptr, count * 2)
            if raw2 is not None:
                if wide_hint or (self.read_bytes(ptr + count * 2, 2) == b"\x00\x00"): # has 0 term?
                    txt16 = try_utf16_slice(raw2, min_chars=min_chars, wide_hint=wide_hint)
                    if txt16 is not None and len(txt16) in (count, count - 1):
                        return txt16, "utf-16-le", len(raw2)

        # 3. UTF-16LE where count is number of bytes
        if raw is not None:
            txt16 = try_utf16_slice(raw, min_chars=min_chars, wide_hint=wide_hint)
            if txt16 is not None:
                return txt16, "utf-16-le", len(raw)

        return None

    def _record_slices(self, site, slices, *, call=None):
        self.root.observations.append({
            "site": hex(site),
            "fn_ea": self.fn_ea,
            "fn": self.fn_name,
            "conditional": self.conditional,
            "slices": slices,
            "call": call,
        })

    def _record_call(self, e, args, *, memory_copy):
        if memory_copy:
            indices = (1,)
        else:
            indices = range(len(args) - 1)

        slices = []
        for i in indices:
            decoded = self._decode_call_slice(args[i], args[i + 1], e["callee"])
            if decoded is None:
                continue
            text, encoding, length = decoded
            slices.append({
                "arg": i,
                "ptr": args[i],
                "len": length,
                "text": text,
                "encoding": encoding,
            })

        if not memory_copy or slices:
            Folder.calls_seq += 1
        if slices:
            unresolved = []
            if not memory_copy:
                for i, arg in enumerate(args):
                    if arg is None:
                        unresolved.append(i)
            self._record_slices(e["ea"], slices, call={
                "id": f"C{Folder.calls_seq}",
                "callee": e["callee"],
                "arg_count": len(args),
                "unresolved_args": unresolved,
            })

    def call(self, e):
        name = e["callee"]
        # dbg("nam " + str(name))
        off = part_offset(name)
        # dbg("abc " + str(off))
        if off is not None and e.get("args"):
            base = self.where(e["args"][0])
            if isinstance(base, int):
                return self.load(base + off, e.get("size", 0))
            return None

        args = []
        for arg in e["args"]:
            args.append(self.value(arg))

        # (shall be relevant for obfstr)
        if name in ("__ROL4__", "__ROR4__") and len(args) == 2:
            if isinstance(args[0], int) and isinstance(args[1], int):
                x = args[0] % (256 ** 4)
                if name == "__ROL4__":
                    k = args[1] % 32
                else:
                    k = (32 - args[1]) % 32
                if k == 0:
                    return x
                rotated = (x << k) | (x >> (32 - k))
                return rotated % (256 ** 4)

        # copy into stack and still scan (src, len) below
        memory_copy = name in ("memcpy", "qmemcpy", "memmove") and len(args) >= 3
        if memory_copy:
            self.copy(args[0], args[1], args[2])

        # write repeated byte into stack and return dst early
        if name == "memset" and len(args) >= 3:
            dst, byte_val, count = args[0], args[1], args[2]
            if isinstance(dst, int) and isinstance(byte_val, int) and isinstance(count, int):
                if STACK <= dst < STACK_END and 0 < count <= 6769:
                    for i in range(count):
                        self.mem[dst + i] = byte_val % 256
                return dst

        self._record_call(e, args, memory_copy=memory_copy)
        if memory_copy:
            return args[0]

        # inline small helpers (depth < 2; JSON body < 16 KB) sharing self.mem
        target = e.get("target")
        if target:
            callee = self.functions.get(hex(target))
        else:
            callee = None
        if callee and self.depth < 2 and callee.get("small"):
            sub = Folder(self.segs, hex(target), callee, self.functions, parent=self, args=args)
            try:
                sub.stmt(sub.body)
            except OutOfBudget:
                if self.root.total > TOTAL_BUDGET:
                    raise
                return None
            return sub.effective_return()

        # if unknown callee clear bytes starting at each passed stack pointer
        for a in args:
            if isinstance(a, int) and STACK <= a < STACK_END:
                fid = (a - STACK) // 0x100_0000
                end = None
                for lo, hi in self.root.frame_vars.get(fid, ()):
                    if lo <= a < hi:
                        if end is None or hi > end:
                            end = hi
                if end is not None:
                    limit = max(16, end - a)
                else:
                    limit = 16
                limit = min(4096, limit)
                for i in range(limit):
                    self.mem.pop(a + i, None)

        if name.startswith("_") or name.isupper():
            miss("call", name)
        return None

    def effective_return(self):
        if not self.early_rets:
            return self.ret
        vals = set(self.early_rets)
        if self.ret is not None:
            vals.add(self.ret)
        else:
            return None
        if len(vals) == 1:
            return next(iter(vals))
        return None

    @staticmethod
    def _intersect_mem(mem_a, mem_b):
        result = {}
        for k, v in mem_a.items():
            if mem_b.get(k) == v:
                result[k] = v
        return result

    def stmt(self, s):
        op = s["op"]
        if op == "block":
            for child in s["body"]:
                r = self.stmt(child)
                if r:
                    return r
            return None
        if op == "expr":
            self.value(s["expr"])
            return None
        if op == "return":
            if "expr" in s:
                self.ret = self.value(s["expr"])
            else:
                self.ret = None
            return "return"
        if op in ("break", "continue"):
            return op

        if op == "if":
            c = self.value(s["cond"])
            if c is not None:
                if c:
                    branch = s.get("yes")
                else:
                    branch = s.get("no")
                if branch:
                    return self.stmt(branch)
                return None

            before = dict(self.mem)
            before_ret = self.ret
            prev_cond = self.conditional
            self.conditional = True
            try:
                if s.get("yes"):
                    r1 = self.stmt(s["yes"])
                else:
                    r1 = None
                mem_yes = dict(self.mem)
                ret_yes = self.ret

                self.mem.clear()
                self.mem.update(before)
                self.ret = before_ret
                if s.get("no"):
                    r2 = self.stmt(s["no"])
                else:
                    r2 = None
                mem_no = dict(self.mem)
                ret_no = self.ret
            finally:
                self.conditional = prev_cond

            if r1 == r2 and r1 is not None:
                self.mem.clear()
                self.mem.update(self._intersect_mem(mem_yes, mem_no))
                if r1 == "return":
                    if ret_yes == ret_no:
                        self.ret = ret_yes
                    else:
                        self.ret = None
                return r1

            if r1 == "return":
                self.early_rets.append(ret_yes)
            if r2 == "return":
                self.early_rets.append(ret_no)
            if r1 == "break" and self.loop_breaks:
                self.loop_breaks[-1].append(mem_yes)
            if r2 == "break" and self.loop_breaks:
                self.loop_breaks[-1].append(mem_no)
            if r1 == "continue" and self.loop_continues:
                self.loop_continues[-1].append(mem_yes)
            if r2 == "continue" and self.loop_continues:
                self.loop_continues[-1].append(mem_no)

            if r1 is None:
                fall_yes = mem_yes
            else:
                fall_yes = None
            if r2 is None:
                fall_no = mem_no
            else:
                fall_no = None

            if fall_yes is not None and fall_no is not None:
                merged = self._intersect_mem(fall_yes, fall_no)
            elif fall_yes is not None:
                merged = fall_yes
            elif fall_no is not None:
                merged = fall_no
            else:
                merged = self._intersect_mem(mem_yes, mem_no)
                self.mem.clear()
                self.mem.update(merged)
                if r1 in ("break", "continue"):
                    return r1
                return r2

            self.mem.clear()
            self.mem.update(merged)
            self.ret = before_ret
            return None

        if op in ("for", "while", "do"):
            if op == "for":
                self.value(s["init"])
            breaks = []
            continues = []
            self.loop_breaks.append(breaks)
            self.loop_continues.append(continues)
            const_forever = (s["cond"].get("op") == "num" and bool(s["cond"].get("value")))
            break_iters = 0
            try:
                for it in range(LOOP_BOUND):
                    if op != "do" or it > 0:
                        c = self.value(s["cond"])
                        if not c:
                            break
                    before = dict(self.mem)
                    continues.clear()
                    r = self.stmt(s["body"])
                    if r == "return":
                        if not breaks:
                            return "return"
                        break
                    if continues:
                        if r != "continue":
                            merged = dict(self.mem)
                        else:
                            merged = None
                        for cm in continues:
                            if merged is None:
                                merged = cm
                            else:
                                merged = self._intersect_mem(merged, cm)
                        if merged is not None:
                            self.mem.clear()
                            self.mem.update(merged)
                    if r == "break":
                        break
                    if op == "for":
                        self.value(s["step"])
                    if self.mem == before:
                        break
                    if const_forever and breaks:
                        break_iters += 1
                        if break_iters >= UNBOUNDED_BREAK_CAP:
                            break
            finally:
                self.loop_breaks.pop()
                self.loop_continues.pop()

            for bm in breaks:
                merged = self._intersect_mem(self.mem, bm)
                self.mem.clear()
                self.mem.update(merged)
            return None

        if op != "empty":
            miss("stmt_op", op)
            self.root.warnings.add("unsupported stmt " + op)
        return None

    def run(self):
        try:
            self.stmt(self.body)
        except OutOfBudget:
            dbg("step budget!!!!!!!!")
        except Exception as e:
            dbg(e)
        return self.observations


def main(src, dst):
    print("start")

    with open(src, "r", encoding="utf-8") as f:
        facts = json.load(f)

    records = {}
    calls_out = []
    warnings = {}

    def add_record(where, text, enc, length, exact, rec_type, use=None):
        key = (where, text, enc)
        if key not in records:
            records[key] = {
                "id": f"A{len(records) + 1}",
                "text": text,
                "encoding": enc,
                "ptr": where,
                "len": length,
                "exact": exact,
                "recovery": rec_type,
                "uses": [],
            }
        if use and use not in records[key]["uses"]:
            records[key]["uses"].append(use)
        return records[key]["id"]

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
                        add_record(hex(ptr), value, "utf-8", leng, True, "data_segment",{"site": hex(start_ea + i), "kind": "data"})
                    break

    dbg("eval funcs...")
    for fn in facts["functions"].values():
        fn["small"] = len(json.dumps(fn["body"])) < 16000

    for fn_ea, fn in facts["functions"].items():
        folder = Folder(segs, fn_ea, fn, facts["functions"])
        for observation in folder.run():
            call = observation["call"]
            site_function = observation["fn_ea"]
            if call is not None:
                kind = "call"
            else:
                kind = "store"

            for recovered in observation["slices"]:
                ptr = recovered["ptr"]
                if STACK <= ptr < STACK_END:
                    frame_id = (ptr - STACK) // 0x100_0000
                    where = "frame:" + folder.frame_owners.get(frame_id, site_function)
                    rec_type = "decoded"
                else:
                    if LIT <= ptr < LIT_END:
                        where = "literal:" + site_function
                    else:
                        where = hex(ptr)
                    if call is not None:
                        rec_type = "call_argument"
                    else:
                        rec_type = "stack_slice"

                use = {
                    "site": observation["site"],
                    "kind": kind,
                    "fn_ea": site_function,
                    "fn": observation["fn"],
                    "conditional": observation["conditional"],
                }
                if call is not None:
                    use.update(call_id=call["id"], callee=call["callee"], arg=recovered["arg"])

                artifact_id = add_record(
                    where, recovered["text"], recovered["encoding"], recovered["len"],
                    True, rec_type, use,
                )
                if call is not None:
                    recovered.update(ptr=where, artifact_id=artifact_id)

            if call is not None:
                calls_out.append({
                    "id": call["id"],
                    "site": observation["site"],
                    "callee": call["callee"],
                    "fn_ea": site_function,
                    "fn": observation["fn"],
                    "conditional": observation["conditional"],
                    "arg_count": call["arg_count"],
                    "slices": observation["slices"],
                    "unresolved_args": call["unresolved_args"],
                })

        if folder.warnings:
            warnings[fn_ea] = sorted(folder.warnings)

    dbg("filter and merge baseline ida strings...")
    spans = []
    for r in records.values():
        if not r["ptr"].startswith("0x"):
            continue
        lo = int(r["ptr"], 16)
        hi = lo + r["len"]
        spans.append((lo, hi))
    spans.sort()
    starts = []
    for lo, hi in spans:
        starts.append(lo)

    for s in facts["ida_strings"]:
        start = s["ptr"]
        end = start + s["len"]
        first = bisect.bisect_left(starts, start - MAX_LEN * 6.7)
        last = bisect.bisect_left(starts, end)

        covered = 0
        covered_until = start
        for lo, hi in spans[first:last]:
            lo = max(lo, covered_until)
            hi = min(hi, end)
            if lo < hi:
                covered += hi - lo
                covered_until = hi

        if covered * 2 >= s["len"]:
            continue

        if (s.get("strtype", 0) & 0xFF) == 1:
            enc = "utf-16-le"
        else:
            enc = "utf-8"
        add_record(hex(start), s["text"], enc, s["len"], False, "ida_string")

    rec = list(records.values())
    with open(dst, "w", encoding="utf-8") as f:
        json.dump({"artifacts": rec, "calls": calls_out, "warnings": warnings}, f, indent=2, ensure_ascii=False)

    print("done")
    if UNHANDLED:
        print(" ")
        for (kind, name), count in UNHANDLED.most_common():
            print(kind + "  \t" + name + "  \t" + str(count))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

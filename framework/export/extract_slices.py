"""
This script dumps all strings that are directly in .data or .rodata
aswell as string slices in arguments and dumps them to a json file for further processing

For reference https://share.gemini.google/xO1NS7hZSPzW was used.
"""

import json
from pathlib import Path
import ida_segment
import ida_bytes
import idautils
import ida_hexrays as hx
import idc

def dbg(o):
    if 0 == 0:
        print("[DBG] " + str(o))


def get_text(ptr, length):

    if not (2 <= length <= 999): # consider bumping?
        #dbg("small big")
        return None
    if not (ida_bytes.is_mapped(ptr) and ida_bytes.is_mapped(ptr + length - 1)):
        #dbg("invalid seg")
        return None
    if not ida_bytes.get_bytes(ptr, length):
        dbg("FATAL; CANNOT GET BYTES")
        return None

    try:
        s = ida_bytes.get_bytes(ptr, length).decode("utf-8")
        for c in s:
            if not (c.isprintable()) and (c not in "\r\n\t"):
                break
        else:
            return s
    except Exception as e:
        dbg(e)
        return None

    return None

def main():
    print("start")

    rec = []
    seen1 = []
    seen2 = []

    print("static sclices in non executing segments")
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        dbg(ida_segment.get_segm_name(seg) + " " + hex(seg_ea))
        if not seg or (seg.perm & ida_segment.SEGPERM_EXEC): # would be redundant to look trough .text
            dbg("exec seg")
            continue

        size = seg.end_ea - seg.start_ea
        data = ida_bytes.get_bytes(seg.start_ea, size)
        if not data:
            continue

        for i in range(0, size - 16 + 1, 8):
            ptr = int.from_bytes(data[i : i + 8], "little")
            leng = int.from_bytes(data[i + 8 : i + 16], "little")
            t = get_text(ptr, leng)
            if t:
                key = (hex(ptr), leng, t)
                if key not in seen1:
                    seen1.append(key)
                    rec.append({
                        "source": "data_segment",
                        "loc": hex(seg.start_ea + i),
                        "ptr": hex(ptr),
                        "len": leng,
                        "text": t
                    })
    dbg(seen1)

    print("search calls for argument slices...")
    # https://hex-rays.com/blog/hex-rays-decompiler-primer
    class CallVisitor(hx.ctree_visitor_t):
        def __init__(self):
            super().__init__(hx.CV_FAST)

        def visit_expr(self, e):
            if e.op == hx.cot_call:
                if e.x.op == hx.cot_obj:
                    fn = idc.get_name(e.x.obj_ea)
                else:
                    fn = "indirect"

                for i in range(len(e.a) - 1): # looks like not nececarily its arg 0 as ptr arg 1 as lenght, so we shall test all

                    k = e.a[i]
                    while k and k.op in (hx.cot_cast, hx.cot_ref):
                        k = k.x
                    if k and k.op == hx.cot_obj:
                        ptr = k.obj_ea
                    else:
                        ptr = None


                    if e.a[i + 1].op == hx.cot_num:
                        leng = e.a[i + 1].numval()
                    else:
                        leng = None

                    if ptr and leng:
                        text = get_text(ptr, leng)
                        if text:
                            key = (ptr, leng, text, hex(e.ea))
                            if key not in seen2:
                                seen2.append(key)
                                rec.append({
                                    "source": "call_argument",
                                    "loc": hex(e.ea),
                                    "fn": fn,
                                    "ptr": hex(ptr),
                                    "len": leng,
                                    "text": text
                                })
            return 0 # otherwise it would abort walk

    v = CallVisitor()
    funcs = list(idautils.Functions())

    for idx, ea in enumerate(funcs):
        # TODO maybe skip stubs + giant functions
        try:
            cf = hx.decompile(ea)
            if cf:
                v.apply_to(cf.body, None)
        except Exception:
            pass
    dbg(seen2)
    with open(Path(idc.get_idb_path()).parent / "o.json", "w", encoding="utf-8") as f:
        json.dump(rec, f, indent=2, ensure_ascii=False)

    print("done")

main()

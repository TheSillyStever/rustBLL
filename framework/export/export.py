"""
Dumper of IDA stuff to work later independently

For reference https://share.gemini.google/xO1NS7hZSPzW was used.
"""

import json
from pathlib import Path
import ida_segment
import ida_bytes
import ida_nalt
import idautils
import ida_funcs
import ida_hexrays as hx
import idc
import ida_kernwin

def dbg(o):
    if 0 == 0:
        print("[DBG] " + str(o))


def main():
    facts = {
        "input_sha256": ida_nalt.retrieve_input_file_sha256().hex(),
        "segments": [],
        "ida_strings": [],
        "functions": [],
        "warnings": [],
    }
    # 1 segments
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        facts["segments"].append({
            "name": ida_segment.get_segm_name(seg),
            "start": seg.start_ea,
            "exec": bool(seg.perm & ida_segment.SEGPERM_EXEC),
            "data": ida_bytes.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea).hex(),
        })
        dbg(ida_segment.get_segm_name(seg))

    # 2 baseline IDA strings
    skibidi = idautils.Strings()
    skibidi.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=4)
    for s in skibidi:
        facts["ida_strings"].append({"ptr": s.ea, "len": s.length, "text": str(s)}) # todo maybe deduplicate?

    # 3 dump funcs for later processing (ts runs for a few mins btw 💀, we aint optimizing shit)
    for ea in idautils.Functions():
        #f = ida_funcs.get_func(ea)
        cf = hx.decompile(ea)

        class Dump(hx.ctree_visitor_t):
            def __init__(self):
                super().__init__(hx.CV_FAST)

            def visit_insn(self, s):
                #dbg("statement", hx.get_ctype_name(s.op), hex(s.ea))
                facts["functions"].append({"statement": "", "name": hx.get_ctype_name(s.op), "ea":hex(s.ea)})
                return 0

            def visit_expr(self, e):
                #dbg("expr", hx.get_ctype_name(e.op), hex(e.ea))
                facts["functions"].append({"expr": "", "name": hx.get_ctype_name(e.op), "ea":hex(e.ea)})
                return 0

        Dump().apply_to(cf.body, None)

    out = Path(idc.get_idb_path()).parent / "facts.json"
    out.write_text(json.dumps(facts), encoding="utf-8")
    print("done")


main()

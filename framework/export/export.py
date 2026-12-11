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

def dbg(o):
    if 0 == 0:
        print("[DBG] " + str(o))

OP = {}
for n in dir(hx):
    if n.startswith(("cot_", "cit_")):
        # k = getattr(hx, n)
        # dbg(k)
        OP[getattr(hx, n)] = n[4:] # value

# print(OP)
# print("")
# print(dir(ida_hexrays))


def expression(e):
    op = OP.get(e.op, str(e.op))
    size = e.type.get_size()
    if 0 < size <= 4096:
        ressize = size
    else:
        ressize = 0
    d = {
        "op": op,
        "ea": e.ea,
        "size": ressize,
    }


    if op == "num":
        d["value"] = e.numval()

    elif op == "str":
        d["text"] = e.string

    elif op == "var":
        d["var"] = e.v.idx
        d["array"] = e.type.is_array()

    elif op == "obj":
        d["addr"] = e.obj_ea
        d["array"] = e.type.is_array()
        d["refwidth"] = e.refwidth

    elif op == "helper":
        d["name"] = e.helper

    elif op == "call":
        if e.x.op == hx.cot_obj:
            d["callee"] = idc.get_name(e.x.obj_ea)
            d["target"] = e.x.obj_ea
        elif e.x.op == hx.cot_helper:
            d["callee"] = e.x.helper
        else:
            d["callee"] = "indirect"
        d["args"] = [expression(a) for a in e.a]

    elif op in ("memref", "memptr"): # member reference, member via pointer; for e.g. structs
        d["x"] = expression(e.x)
        xt = e.x.type
        if op == "memptr" and xt.is_ptr():
            xt = xt.get_pointed_object()
        is_u = bool(xt.is_union())
        d["union"] = is_u
        d["off"] = 0 if is_u else e.m

    elif op == "tern":
        d.update(x=expression(e.x), y=expression(e.y), z=expression(e.z))

#     tung = set()
#
#     for name in dir(hx):
#         if name.startswith("cot_"):
#             op = getattr(hx, name)
#             if hx.is_binary(op):
#                 tung.add(name[4:])
#
#     print(tung)

    elif op in {'asgsdiv', 'ne', 'ushr', 'land', 'uge', 'asg', 'asgband', 'asgumod', 'asgbor', 'bor', 'fadd', 'idx', 'sub', 'eq', 'comma', 'ugt', 'asgxor', 'umod', 'udiv', 'sshr', 'asgsshr', 'xor', 'asgadd', 'asgshl', 'asgsub', 'sle', 'slt', 'lor', 'ule', 'sdiv', 'sge', 'asgsmod', 'fdiv', 'mul', 'band', 'shl', 'ult', 'asgudiv', 'asgmul', 'fmul', 'add', 'sgt', 'fsub', 'asgushr', 'smod'}:
        d["x"] = expression(e.x)
        d["y"] = expression(e.y)
        if op in ("add", "sub", "asgadd", "asgsub") and e.x.type.is_ptr():
            # if 0 <= e.x.type.get_pointed_object().get_size() <= 6769:
            #     dbg("catastrophical")
            # else:
            d["scale"] = e.x.type.get_pointed_object().get_size()


    # tungtung = set()
    #
    # for name in dir(hx):
    #     if name.startswith("cot_"):
    #         op = getattr(hx, name)
    #         if hx.is_unary(op):
    #             tungtung.add(name[4:])
    #
    # print(tungtung)

    elif op in {'neg', 'fneg', 'predec', 'ref', 'preinc', 'bnot', 'ptr', 'lnot', 'postinc', 'cast', 'postdec'}:
        d["x"] = expression(e.x)
        if op in ("preinc", "postinc", "predec", "postdec") and e.x.type.is_ptr():
            # if 0 <= e.x.type.get_pointed_object().get_size() <= 6769:
            #     dbg("catastrophical")
            # else:
            d["scale"] = e.x.type.get_pointed_object().get_size()

    return d  # anything else stays a bare {"op": ...}, the folder treats it as unknown


def controlflow(s):
    op = OP.get(s.op, str(s.op))
    d = {"op": op}

    if op == "block":
        eb = []
        for child in s.cblock:
            eb.append(controlflow(child))

        d["body"] = eb

    elif op == "expr":
        d["expr"] = expression(s.cexpr)

    elif op == "return":
        d["expr"] = expression(s.creturn.expr)

    elif op == "if":
        d["cond"] = expression(s.cif.expr)
        d["yes"] = controlflow(s.cif.ithen)
        if s.cif.ielse:
            d["no"] = controlflow(s.cif.ielse)

    elif op in ("for", "while", "do"):
        loop = getattr(s, "c" + op)
        d["cond"] = expression(loop.expr)
        d["body"] = controlflow(loop.body)
        if op == "for":
            d["init"] = expression(loop.init)
            d["step"] = expression(loop.step)

    return d  # switch/goto etc unimplemented for now


def main():
    facts = {
        "input_sha256": ida_nalt.retrieve_input_file_sha256().hex(),
        "segments": [],
        "ida_strings": [],
        "functions": {},
        "warnings": [],
    }
    # 1 segments
    for seg_ea in idautils.Segments():
        seg = ida_segment.getseg(seg_ea)
        #ni = ida_bytes.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea)
        facts["segments"].append({
            "name": ida_segment.get_segm_name(seg),
            "start": seg.start_ea,
            "exec": bool(seg.perm & ida_segment.SEGPERM_EXEC),
            "data": (ida_bytes.get_bytes(seg.start_ea, seg.end_ea - seg.start_ea) or b"").hex(),
        })
        dbg(ida_segment.get_segm_name(seg))

    # 2 baseline IDA strings
    skibidi = idautils.Strings()
    skibidi.setup(strtypes=[ida_nalt.STRTYPE_C, ida_nalt.STRTYPE_C_16], minlen=4, only_7bit=False)
    for s in skibidi:
        facts["ida_strings"].append({"ptr": s.ea, "len": s.length, "strtype": s.strtype, "text": str(s)})

    # 3 get funcs to emulate later
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        if f.end_ea - ea > 32768 * 100:  # todo
            dbg("too big")
            facts["warnings"].append({"ea": ea, "why": "too big"})
            continue

        try:
            cf = hx.decompile(ea)
        except Exception as ex:
            dbg(ex)
            facts["warnings"].append({"ea": ea, "why": str(ex)})
            continue

        if not cf:
            #dbg("catastrophical failure")
            continue

        lvars = []
        for lv in cf.get_lvars():
            lvars.append({
                "name": lv.name,
                "width": lv.width,
                "stkoff": lv.location.stkoff() if lv.is_stk_var() else None}) # = stack offset

        facts["functions"][hex(ea)] = {
            "name": idc.get_func_name(ea),
            "args": list(cf.argidx),
            "lvars": lvars,
            "body": controlflow(cf.body),
        }

    #dbg(facts)
    out = Path(idc.get_idb_path()).parent / "facts.json"
    out.write_text(json.dumps(facts), encoding="utf-8")
    dbg("done")


main()

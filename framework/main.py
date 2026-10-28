import ida_hexrays as hx
import ida_kernwin

ss = hx.decompile(ida_kernwin.get_screen_ea())
for i, tung in enumerate(ss.body.cblock):
    if tung.opname == "expr":
        print(f"{i}: {tung.cexpr.opname}")
    elif tung.opname in ("while", "for"):
        print(f"{i}: loop ({tung.opname})")
    elif tung.opname == "return":
        print(f"{i}: return")

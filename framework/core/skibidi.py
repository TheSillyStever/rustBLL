from ida_funcs import get_func_name
from idautils import ida_name
import idautils
import ida_nalt
import ida_funcs
import ida_kernwin

def main():

    f = ida_nalt.get_root_filename()
    print(f)

    print("skibidi")

    x = ida_name.get_name_ea(0, "main")

    print(get_func_name(x))

    ida_kernwin.info("enrique")

    # for i, adr in enumerate(idautils.Functions()):
    #     name = ida_funcs.get_func_name(adr)
    #     print(f"{adr:#x}: {name}")

    #     if i == 9:
    #         break


if __name__ == "__main__":
    main()
import idautils
import ida_nalt
import ida_funcs


def main():

    f = ida_nalt.get_root_filename()
    print(f)

    print("skibidi")


    for i, adr in enumerate(idautils.Functions()):
        name = ida_funcs.get_func_name(adr)
        print(f"{adr:#x}: {name}")

        if i == 9:
            break


if __name__ == "__main__":
    main()
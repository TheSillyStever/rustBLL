from idautils import idc
from ida_funcs import get_func_name
from idautils import ida_name
import idautils
import ida_nalt
import ida_funcs
import ida_kernwin


def main():
    ida_kernwin.info(str(idc.get_inf_attr(idc.INF_MIN_EA)))
    ida_kernwin.info(str(idc.get_inf_attr(idc.INF_MAX_EA)))

    x = idc.get_inf_attr(idc.INF_MIN_EA)

    for i in range(x, idc.get_inf_attr(idc.INF_MAX_EA)):
        print(hex(i))



if __name__ == "__main__":
    main()
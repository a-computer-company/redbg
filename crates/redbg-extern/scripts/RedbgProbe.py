# Probe IDA for what a redbg decompiler provider needs to know.
#
# Run once on a machine with IDA Pro and a Hex-Rays licence, then hand the output back:
#
#   idat64 -A -S"RedbgProbe.py /tmp/redbg-probe.txt" -L/tmp/ida.log <some-binary>
#   ida64  -A -S"RedbgProbe.py /tmp/redbg-probe.txt" -L/tmp/ida.log <some-binary>
#
# It answers the questions that cannot be answered from documentation: whether `-A -S` really
# runs headless, what `decompile()` raises and on which functions, and which of the several
# line->address routes Hex-Rays offers actually works in this version. Nothing is written
# except the report.

import traceback

OUT = []


def note(label, value):
    OUT.append("%-28s %s" % (label, value))


def main():
    import ida_auto, ida_funcs, ida_ida, ida_kernwin, ida_pro, idaapi, idautils

    note("ida version", idaapi.get_kernel_version())
    note("batch mode", ida_kernwin.cvar.batch)
    note("input file", ida_ida.inf_get_input_file_path())
    note("min ea", hex(ida_ida.inf_get_min_ea()))

    ida_auto.auto_wait()
    note("auto_wait", "returned")

    try:
        import ida_hexrays
    except ImportError as e:
        note("hexrays import", "FAILED: %s" % e)
        return
    ok = ida_hexrays.init_hexrays_plugin()
    note("hexrays available", ok)
    if not ok:
        note("conclusion", "no decompiler licence for this architecture")
        return
    note("hexrays version", ida_hexrays.get_hexrays_version())

    functions = list(idautils.Functions())
    note("functions", len(functions))

    decompiled = 0
    failures = {}
    sample = None
    for ea in functions:
        try:
            cfunc = ida_hexrays.decompile(ea)
            if cfunc is None:
                failures["returned None"] = failures.get("returned None", 0) + 1
                continue
            decompiled += 1
            if sample is None:
                sample = (ea, cfunc)
        except Exception as e:  # noqa: BLE001 - the point is to learn what it raises
            key = type(e).__name__
            failures[key] = failures.get(key, 0) + 1
    note("decompiled", decompiled)
    note("failures", failures or "none")

    if sample is None:
        return
    ea, cfunc = sample
    note("sample function", "%x %s" % (ea, ida_funcs.get_func_name(ea)))
    note("sample size", ida_funcs.get_func(ea).size())

    # Route 1: the printed pseudocode, line by line.
    try:
        lines = cfunc.get_pseudocode()
        note("get_pseudocode lines", len(lines))
        text = ida_hexrays.tag_remove(lines[0].line) if len(lines) else ""
        note("first line", repr(text))
    except Exception:
        note("get_pseudocode", "FAILED\n%s" % traceback.format_exc())

    # Route 2: line -> address, which is what the panes need to follow each other. Several
    # of these exist and which one works varies by version; report all of them.
    try:
        anchor = ida_hexrays.ctree_item_t()
        found = []
        for i in range(min(len(cfunc.get_pseudocode()), 40)):
            if cfunc.get_line_item(cfunc.get_pseudocode()[i].line, 0, True, None, anchor, None):
                item_ea = anchor.it.ea if anchor.it else idaapi.BADADDR
                if item_ea != idaapi.BADADDR:
                    found.append((i, hex(item_ea)))
        note("get_line_item mapped", "%d of first 40: %s" % (len(found), found[:6]))
    except Exception:
        note("get_line_item", "FAILED\n%s" % traceback.format_exc())

    try:
        eamap = cfunc.get_eamap()
        note("get_eamap entries", len(eamap))
    except Exception:
        note("get_eamap", "FAILED\n%s" % traceback.format_exc())

    try:
        boundaries = cfunc.get_boundaries()
        note("get_boundaries entries", len(boundaries))
    except Exception:
        note("get_boundaries", "FAILED\n%s" % traceback.format_exc())

    OUT.append("")
    OUT.append("--- first 30 lines of pseudocode ---")
    for i, line in enumerate(cfunc.get_pseudocode()):
        if i >= 30:
            break
        OUT.append(ida_hexrays.tag_remove(line.line))


if __name__ == "__main__":
    import sys

    try:
        main()
    except Exception:
        OUT.append("PROBE FAILED\n%s" % traceback.format_exc())
    report = "\n".join(OUT) + "\n"
    target = sys.argv[1] if len(sys.argv) > 1 else "/tmp/redbg-probe.txt"
    with open(target, "w") as f:
        f.write(report)
    print(report)
    try:
        import ida_pro

        ida_pro.qexit(0)
    except ImportError:
        pass

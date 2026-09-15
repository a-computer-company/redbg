# Probe IDA for what a redbg decompiler provider needs to know.
#
# The provider in `decompiler.rs` was written against this on IDA Professional 9.1; run it
# again on another version or another architecture before trusting it there:
#
#   TVHEADLESS=1 idat -c -A -S"RedbgProbe.py /tmp/redbg-probe.txt" -L/tmp/ida.log <some-binary>
#
# `TVHEADLESS` is not optional: without it IDA's text UI refuses to start with redirected
# stdio, and with a terminal it reads the terminal. It answers what documentation cannot:
# what `decompile()` raises and on which functions, and which of the several line->address
# routes Hex-Rays offers actually works in this version. Nothing is written except the report.

import traceback

OUT = []


def note(label, value):
    OUT.append("%-28s %s" % (label, value))


def main():
    import ida_auto, ida_funcs, ida_ida, ida_kernwin, ida_lines, ida_nalt, idaapi, idautils

    note("ida version", idaapi.get_kernel_version())
    note("batch mode", ida_kernwin.cvar.batch)
    note("input file", ida_nalt.get_input_file_path())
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
        text = ida_lines.tag_remove(lines[0].line) if len(lines) else ""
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

    # Route 3: every COLOR_ADDR anchor on the line, resolved through the ctree item table.
    # This is the one the provider uses, because on 9.1 it maps nearly twice as many lines
    # as route 2 does.
    try:
        tag = ida_lines.SCOLOR_ON + chr(ida_lines.COLOR_ADDR)
        mapped = 0
        for line in cfunc.get_pseudocode():
            text, at, found = line.line, 0, set()
            while True:
                at = text.find(tag, at)
                if at < 0:
                    break
                start = at + len(tag)
                at = start + ida_lines.COLOR_ADDR_SIZE
                anchor = ida_hexrays.ctree_anchor_t()
                anchor.value = int(text[start:at], 16)
                if not anchor.is_citem_anchor():
                    continue
                index = anchor.get_index()
                if 0 <= index < len(cfunc.treeitems):
                    if cfunc.treeitems[index].ea != idaapi.BADADDR:
                        found.add(cfunc.treeitems[index].ea)
            mapped += 1 if found else 0
        note("anchor tags mapped", "%d of %d" % (mapped, len(cfunc.get_pseudocode())))
    except Exception:
        note("anchor tags", "FAILED\n%s" % traceback.format_exc())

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
        OUT.append(ida_lines.tag_remove(line.line))


if __name__ == "__main__":
    # Script arguments arrive here, not in `sys.argv`, and IDA splits this value on spaces.
    import idc

    try:
        main()
    except Exception:
        OUT.append("PROBE FAILED\n%s" % traceback.format_exc())
    report = "\n".join(OUT) + "\n"
    target = idc.ARGV[1] if len(idc.ARGV) > 1 else "/tmp/redbg-probe.txt"
    with open(target, "w") as f:
        f.write(report)
    print(report)
    try:
        import ida_pro

        ida_pro.qexit(0)
    except ImportError:
        pass

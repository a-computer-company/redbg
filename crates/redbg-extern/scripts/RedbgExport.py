# Exports decompiled C for every function as JSON lines, with the address each line came
# from so the two panes can follow each other. The IDA half of RedbgExport.java, emitting
# the same records so both providers feed one parser.
#
#   idat -c -A -SRedbgExport.py decomp.jsonl priority.txt -Lida.log -odb.i64 <binary>
#
# IDA splits the `-S` value on spaces itself, so the script and its argument are bare names
# and the working directory is redbg's. Script arguments arrive in `idc.ARGV`, not
# `sys.argv`, and the process has to end in `qexit` or IDA waits for a user who is not there.

import json
import traceback

import ida_auto
import ida_funcs
import ida_hexrays
import ida_ida
import ida_lines
import ida_pro
import idaapi
import idautils
import idc

# A line that maps to more addresses than this is a loop header or a fold; the extra ones
# add size without telling the reader anything new.
MAX_ADDRS_PER_LINE = 64

ADDR_TAG = ida_lines.SCOLOR_ON + chr(ida_lines.COLOR_ADDR)


def line_addrs(cfunc, text):
    """The machine addresses one line of pseudocode was built from.

    Hex-Rays tags each fragment with an anchor naming a ctree item rather than an address,
    so the item table is what turns one into the other. `get_line_item` reads a single
    position and answers for about a third of the lines; reading every anchor on the line
    answers for most of them.
    """
    found = set()
    at = 0
    while len(found) < MAX_ADDRS_PER_LINE:
        at = text.find(ADDR_TAG, at)
        if at < 0:
            break
        start = at + len(ADDR_TAG)
        at = start + ida_lines.COLOR_ADDR_SIZE
        try:
            value = int(text[start:at], 16)
        except ValueError:
            continue
        anchor = ida_hexrays.ctree_anchor_t()
        anchor.value = value
        if not anchor.is_citem_anchor():
            continue
        index = anchor.get_index()
        if 0 <= index < len(cfunc.treeitems):
            ea = cfunc.treeitems[index].ea
            if ea != idaapi.BADADDR:
                found.add(ea)
    return sorted(found)


def render(cfunc):
    """The pseudocode as plain text, and which addresses each line came from.

    Both halves are taken from the same `get_pseudocode` walk, so the text and the line
    numbers cannot describe different things.
    """
    text = []
    lines = []
    for index, sline in enumerate(cfunc.get_pseudocode()):
        text.append(ida_lines.tag_remove(sline.line))
        # Braces and blank lines carry their enclosing block's address, which belongs to a
        # statement further down; recording them would highlight `{` for the first
        # instruction of every function.
        if not text[-1].strip("{}; \t"):
            continue
        addrs = line_addrs(cfunc, sline.line)
        if addrs:
            lines.append({"n": index + 1, "a": ["%x" % a for a in addrs]})
    return "\n".join(text), lines


def order(priority_path):
    """Entry addresses, the ones redbg asked for first.

    The wait that matters is not how long the whole binary takes but how long the function
    on screen takes, and that is decided here. Everything still gets decompiled; the list
    only says what comes first.
    """
    order = []
    seen = set()
    try:
        with open(priority_path) as f:
            wanted = [line.strip() for line in f if line.strip()]
    except (IOError, OSError):
        wanted = []
    for text in wanted:
        try:
            ea = int(text, 16)
        except ValueError:
            continue
        func = ida_funcs.get_func(ea)
        # An address inside a function is as good as its entry: the cursor is rarely on the
        # first byte of the thing being read.
        if func is not None and func.start_ea not in seen:
            seen.add(func.start_ea)
            order.append(func.start_ea)
    for ea in idautils.Functions():
        if ea not in seen:
            seen.add(ea)
            order.append(ea)
    return order


def export(out, priority_path):
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        # Hex-Rays is a separate product from IDA and is licensed per architecture, so an
        # IDA that decompiles x86-64 may have nothing to say about this binary. redbg reads
        # this line back and reports it; it carries no `va`, so the shared parser ignores it.
        with open(out, "w") as w:
            w.write(json.dumps({"error": "the Hex-Rays decompiler is not available for %s"
                                         % ida_ida.inf_get_procname()}) + "\n")
        return 0

    todo = order(priority_path)
    count = 0
    with open(out, "w") as w:
        # Announced before the first function, because only this side knows how many there
        # will be — redbg counts functions differently and would disagree.
        w.write(json.dumps({"total": len(todo)}) + "\n")
        w.flush()
        for ea in todo:
            func = ida_funcs.get_func(ea)
            if func is None:
                continue
            try:
                cfunc = ida_hexrays.decompile(ea)
            except ida_hexrays.DecompilationFailure:
                continue
            if cfunc is None:
                continue
            code, lines = render(cfunc)
            # The extent matters as much as the code: without it redbg cannot tell which
            # decompiled function covers an address, and IDA's function boundaries do not
            # always coincide with the ones redbg discovered.
            w.write(json.dumps({
                "va": "%x" % ea,
                "size": func.end_ea - func.start_ea,
                "name": ida_funcs.get_func_name(ea),
                "c": code,
                "lines": lines,
            }) + "\n")
            # Flushed per function because redbg reads this file while it is being written:
            # a record still sitting in a buffer is a function the reader cannot show.
            w.flush()
            count += 1
    return count


if __name__ == "__main__":
    target = idc.ARGV[1] if len(idc.ARGV) > 1 else "decomp.jsonl"
    priority = idc.ARGV[2] if len(idc.ARGV) > 2 else "priority.txt"
    try:
        print("redbg: exported %d functions to %s" % (export(target, priority), target))
    except Exception:
        print("redbg: export failed\n%s" % traceback.format_exc())
    ida_pro.qexit(0)

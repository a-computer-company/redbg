// Exports decompiled C for every function as JSON lines, with the address each line came
// from so the two panes can follow each other.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.ClangLine;
import ghidra.app.decompiler.ClangToken;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import java.io.PrintWriter;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;

public class RedbgExport extends GhidraScript {
    /// A line that maps to more addresses than this is a loop header or a fold; the extra
    /// ones add size without telling the reader anything new.
    private static final int MAX_ADDRS_PER_LINE = 64;

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        String out = args.length > 0 ? args[0] : "/tmp/redbg-decomp.jsonl";
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        PrintWriter w = new PrintWriter(out);
        int n = 0;
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            DecompileResults r = d.decompileFunction(f, 30, monitor);
            if (r == null || !r.decompileCompleted()) {
                continue;
            }
            // PrettyPrinter is what produces both halves, so the text and the line numbers
            // are guaranteed to describe the same thing. Taking the C from
            // getDecompiledFunction() and the lines from here would risk them disagreeing.
            PrettyPrinter pp = new PrettyPrinter(f, r.getCCodeMarkup(), null);
            String c = pp.print().getC();
            // The extent matters as much as the code: without it redbg cannot tell which
            // decompiled function covers an address, and Ghidra's function boundaries do
            // not always coincide with the ones redbg discovered.
            long size = f.getBody().getNumAddresses();
            w.println("{\"va\":\"" + f.getEntryPoint() + "\",\"size\":" + size
                      + ",\"name\":" + esc(f.getName()) + ",\"c\":" + esc(c)
                      + ",\"lines\":" + lineMap(pp.getLines()) + "}");
            n++;
        }
        w.close();
        println("redbg: exported " + n + " functions to " + out);
    }

    /// Which machine addresses each line of C came from. Only lines that have one appear;
    /// braces and declarations have no address and are left out rather than guessed at.
    private static String lineMap(List<ClangLine> lines) {
        StringBuilder b = new StringBuilder("[");
        boolean firstLine = true;
        for (ClangLine line : lines) {
            Set<Long> addrs = new TreeSet<>();
            for (ClangToken t : line.getAllTokens()) {
                Address a = t.getMinAddress();
                if (a != null && a.isMemoryAddress() && addrs.size() < MAX_ADDRS_PER_LINE) {
                    addrs.add(a.getOffset());
                }
            }
            if (addrs.isEmpty()) {
                continue;
            }
            if (!firstLine) {
                b.append(',');
            }
            firstLine = false;
            b.append("{\"n\":").append(line.getLineNumber()).append(",\"a\":[");
            boolean firstAddr = true;
            for (Long a : addrs) {
                if (!firstAddr) {
                    b.append(',');
                }
                firstAddr = false;
                b.append('"').append(Long.toHexString(a)).append('"');
            }
            b.append("]}");
        }
        return b.append(']').toString();
    }

    private static String esc(String s) {
        StringBuilder b = new StringBuilder("\"");
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"': b.append("\\\""); break;
                case '\\': b.append("\\\\"); break;
                case '\n': b.append("\\n"); break;
                case '\r': b.append("\\r"); break;
                case '\t': b.append("\\t"); break;
                default: if (c < 0x20) b.append(String.format("\\u%04x", (int) c)); else b.append(c);
            }
        }
        return b.append('"').toString();
    }
}

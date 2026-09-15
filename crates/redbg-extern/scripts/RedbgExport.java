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
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.LinkedHashSet;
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
        String priority = args.length > 1 ? args[1] : null;
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        PrintWriter w = new PrintWriter(out);
        List<Function> todo = order(priority);
        // Announced before the first function, because only this side knows how many there
        // will be — redbg counts functions differently and would disagree.
        w.println("{\"total\":" + todo.size() + "}");
        w.flush();
        int n = 0;
        for (Function f : todo) {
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
            // Flushed per function because redbg reads this file while it is being written:
            // a record still sitting in a buffer is a function the reader cannot show.
            w.flush();
            n++;
        }
        w.close();
        println("redbg: exported " + n + " functions to " + out);
    }

    /// Every function, the ones redbg asked for first.
    ///
    /// The wait that matters is not how long the whole binary takes but how long the
    /// function on screen takes, and that is decided here. Everything still gets
    /// decompiled; the list only says what comes first.
    private List<Function> order(String priority) {
        Set<Function> ordered = new LinkedHashSet<>();
        if (priority != null) {
            List<String> wanted;
            try {
                wanted = Files.readAllLines(Paths.get(priority));
            } catch (Exception e) {
                wanted = new ArrayList<>();
            }
            for (String line : wanted) {
                String text = line.trim();
                if (text.isEmpty()) {
                    continue;
                }
                try {
                    Address a = currentProgram.getAddressFactory().getDefaultAddressSpace()
                            .getAddress(Long.parseLong(text, 16));
                    // An address inside a function is as good as its entry: the cursor is
                    // rarely on the first byte of the thing being read.
                    Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
                    if (f != null) {
                        ordered.add(f);
                    }
                } catch (Exception e) {
                    // A line that is not an address in this program is simply not a
                    // priority; the rest of the list still applies.
                }
            }
        }
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            ordered.add(f);
        }
        return new ArrayList<>(ordered);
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

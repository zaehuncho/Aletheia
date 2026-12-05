// Export hash-bound function annotations or pseudocode from Ghidra headless.
// @category Aletheia

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.regex.Pattern;

import com.google.gson.Gson;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.PrettyPrinter;
import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.Application;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.AbstractFloatDataType;
import ghidra.program.model.data.AbstractIntegerDataType;
import ghidra.program.model.data.BooleanDataType;
import ghidra.program.model.data.CharDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.data.TypeDef;
import ghidra.program.model.data.VoidDataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FlowOverride;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.SourceType;

public class ExportAletheiaAnnotations extends HeadlessScript {
    private static final int MAX_SCANNED = 65536;
    private static final int MAX_ROWS = 4096;
    private static final int MAX_RECORD_BYTES = 3 * 1024 * 1024;
    private static final int MAX_SOURCE_BYTES = 256 * 1024;
    private static final int MAX_SOURCE_LINES = 4096;
    private static final int DECOMPILE_TIMEOUT_SECONDS = 30;
    private static final Pattern SHA256 = Pattern.compile("[a-fA-F0-9]{64}");
    private static final Pattern NAME = Pattern.compile("[a-zA-Z_][a-zA-Z_0-9]{0,127}");
    private static final Pattern PARAMETER = Pattern.compile("[a-zA-Z_][a-zA-Z_0-9]{0,31}");

    private record Argument(String name, String ty) {}
    private record Signature(String return_type, ArrayList<Argument> parameters) {}
    private record Entry(long rva, String name, String name_source, Signature signature,
        String type_source, String prototype, String signature_issue) {}
    private record Coverage(int functions_scanned, int functions_reported, boolean analysis_timed_out,
        String limit_reached) {}
    private record Report(String format, int schema_version, String backend, String backend_version,
        String sample_sha256, int pe_machine, Coverage coverage, ArrayList<Entry> functions) {}
    private record Location(int line, long rva) {}
    private record TailBoundary(long target_rva, int[] jump_bytes) {}
    private record Decompilation(String format, int schema_version, String backend, String backend_version,
        String sample_sha256, int pe_machine, long entry_rva, String name, String source,
        ArrayList<Location> source_locations, ArrayList<String> warnings, TailBoundary tail_boundary) {}

    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1 || args.length > 3 || currentProgram == null ||
                (args.length == 3 && !"--preserve-tail-boundary".equals(args[2]))) {
            throw new IllegalArgumentException("Supply a new JSON output path, an optional function RVA in hex, " +
                "and optionally --preserve-tail-boundary for pseudocode.");
        }
        String hash = currentProgram.getExecutableSHA256();
        int width = currentProgram.getDefaultPointerSize();
        if (hash == null || !SHA256.matcher(hash).matches() ||
            !"Portable Executable (PE)".equals(currentProgram.getExecutableFormat()) ||
            !"x86".equals(currentProgram.getLanguage().getProcessor().toString()) ||
            (width != 4 && width != 8)) {
            throw new IllegalArgumentException("Expected a Windows x86 or x64 PE with a recorded SHA-256.");
        }
        Path destination = Path.of(args[0]).toAbsolutePath();
        int machine = width == 8 ? 0x8664 : 0x014c;
        if (args.length >= 2) {
            if (!args[1].matches("0[xX][a-fA-F0-9]{1,8}")) {
                throw new IllegalArgumentException("Use a 32-bit function RVA in hex, for example 0x1008.");
            }
            long rva = Long.parseLong(args[1].substring(2), 16);
            save(destination, decompile(hash, machine, rva, args.length == 3));
            println("Wrote pseudocode for RVA " + args[1] + " to " + destination);
            return;
        }
        var gson = new Gson();
        var rows = new ArrayList<Entry>();
        var functions = currentProgram.getFunctionManager().getFunctions(true);
        var executable = currentProgram.getMemory().getExecuteSet();
        Address base = currentProgram.getImageBase();
        int scanned = 0;
        int remaining = MAX_RECORD_BYTES;
        String limit = null;
        while (functions.hasNext()) {
            monitor.checkCancelled();
            if (scanned == MAX_SCANNED || rows.size() == MAX_ROWS) {
                limit = scanned == MAX_SCANNED ? "function_scan_limit" : "function_report_limit";
                break;
            }
            Function function = functions.next();
            scanned++;
            Address entry = function.getEntryPoint();
            if (!entry.getAddressSpace().equals(base.getAddressSpace()) || entry.compareTo(base) < 0) {
                continue;
            }
            long rva = entry.subtract(base);
            if (rva < 0 || rva > 0xffffffffL || !executable.contains(entry)) {
                continue;
            }
            Entry row = evidence(function, rva, width);
            if (row == null) {
                continue;
            }
            int bytes = gson.toJson(row).getBytes(StandardCharsets.UTF_8).length + 1;
            if (bytes > remaining) {
                limit = "report_byte_limit";
                break;
            }
            rows.add(row);
            remaining -= bytes;
        }
        var coverage = new Coverage(scanned, rows.size(), analysisTimeoutOccurred(), limit);
        var report = new Report("aletheia-backend-annotations", 1, "ghidra", Application.getApplicationVersion(),
            hash.toLowerCase(Locale.ROOT), machine, coverage, rows);
        save(destination, report);
        println("Wrote " + rows.size() + " function annotations to " + destination);
    }

    private static void save(Path destination, Object report) throws Exception {
        Path temporary = Files.createTempFile(destination.getParent(), ".aletheia-ghidra-", ".tmp");
        try {
            Files.writeString(temporary, new Gson().toJson(report), StandardCharsets.UTF_8);
            Files.move(temporary, destination);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private Decompilation decompile(String hash, int machine, long rva, boolean preserveBoundary)
            throws Exception {
        Address base = currentProgram.getImageBase();
        Address address = base.addNoWrap(rva);
        Function function = getFunctionAt(address);
        var executable = currentProgram.getMemory().getExecuteSet();
        var listing = currentProgram.getListing();
        Instruction instruction = listing.getInstructionAt(address);
        if (rva == 0 || function == null || !executable.contains(address) || instruction == null) {
            throw new IllegalArgumentException("The requested RVA is not an analyzed function entry in executable code.");
        }

        Decompilation original = render(hash, machine, rva, function, null);
        if (!preserveBoundary || machine != 0x8664 || !original.source_locations().isEmpty() ||
                !original.warnings().isEmpty()) {
            return original;
        }
        TailBoundary boundary = directTailBoundary(base, rva, function, instruction);
        if (boundary == null) {
            return original;
        }
        var originalFlows = instruction.getFlows();
        SourceType referenceSource = ordinaryJumpSource(instruction, originalFlows[0]);
        if (referenceSource == null) {
            return original;
        }
        try {
            instruction.setFlowOverride(FlowOverride.CALL_RETURN);
            Decompilation wrapper = render(hash, machine, rva, function, boundary);
            if (!wrapper.source_locations().isEmpty() && wrapper.warnings().isEmpty() &&
                    wrapper.source_locations().stream().allMatch(location -> location.rva() == rva)) {
                println("Preserved direct tail boundary at RVA 0x" + Long.toHexString(rva) +
                    " to RVA 0x" + Long.toHexString(boundary.target_rva()));
                return wrapper;
            }
            return original;
        } finally {
            Instruction restored = listing.getInstructionAt(address);
            restored.setFlowOverride(FlowOverride.NONE);
            if (restored.getFlowOverride() != FlowOverride.NONE ||
                    !Arrays.equals(originalFlows, restored.getFlows()) ||
                    ordinaryJumpSource(restored, originalFlows[0]) != referenceSource) {
                throw new IllegalStateException("Could not restore the original instruction flow.");
            }
        }
    }

    private static SourceType ordinaryJumpSource(Instruction jump, Address target) {
        var references = jump.getReferencesFrom();
        if (references.length != 1) {
            return null;
        }
        var reference = references[0];
        // Ghidra recreates this reference when the flow override changes.
        // Resume only from the standard operand reference it can restore.
        if (!reference.getToAddress().equals(target) ||
                reference.getReferenceType() != RefType.UNCONDITIONAL_JUMP ||
                reference.getOperandIndex() != 0 || !reference.isPrimary() ||
                reference.getSymbolID() != -1 || !reference.isMemoryReference() ||
                reference.isOffsetReference() || reference.isShiftedReference()) {
            return null;
        }
        SourceType source = reference.getSource();
        return source == SourceType.DEFAULT || source == SourceType.ANALYSIS ? source : null;
    }

    private TailBoundary directTailBoundary(Address base, long rva, Function wrapper, Instruction jump)
            throws Exception {
        var body = wrapper.getBody();
        var flow = jump.getFlowType();
        if (jump.getFlowOverride() != FlowOverride.NONE || !flow.isJump() || flow.isConditional() ||
                flow.isComputed() || jump.getFallThrough() != null ||
                body.getNumAddresses() != jump.getLength() || !body.contains(jump.getMinAddress(), jump.getMaxAddress())) {
            return null;
        }
        byte[] bytes = jump.getBytes();
        long displacement;
        if (bytes.length == 2 && Byte.toUnsignedInt(bytes[0]) == 0xeb) {
            displacement = bytes[1];
        } else if (bytes.length == 5 && Byte.toUnsignedInt(bytes[0]) == 0xe9) {
            displacement = java.nio.ByteBuffer.wrap(bytes, 1, 4)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN).getInt();
        } else {
            return null;
        }
        long targetRva = rva + bytes.length + displacement;
        if (targetRva <= 0 || targetRva > 0xffffffffL) {
            return null;
        }
        Address target = base.addNoWrap(targetRva);
        Address[] flows = jump.getDefaultFlows();
        var memory = currentProgram.getMemory();
        if (body.contains(target) || flows.length != 1 || !target.equals(flows[0]) ||
                !Arrays.equals(flows, jump.getFlows()) || !memory.getExecuteSet().contains(target) ||
                getFunctionAt(target) == null || currentProgram.getListing().getInstructionAt(target) == null) {
            return null;
        }
        int[] encoded = new int[bytes.length];
        for (int i = 0; i < bytes.length; i++) encoded[i] = Byte.toUnsignedInt(bytes[i]);
        return new TailBoundary(targetRva, encoded);
    }

    private Decompilation render(String hash, int machine, long rva, Function function, TailBoundary boundary)
            throws Exception {
        Address base = currentProgram.getImageBase();
        var executable = currentProgram.getMemory().getExecuteSet();
        var listing = currentProgram.getListing();
        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram)) {
                throw new IllegalStateException("Could not start the Ghidra decompiler: " + decompiler.getLastMessage());
            }
            var result = decompiler.decompileFunction(function, DECOMPILE_TIMEOUT_SECONDS, monitor);
            if (!result.decompileCompleted() || result.getCCodeMarkup() == null) {
                throw new IllegalStateException("Ghidra decompilation did not complete: " + result.getErrorMessage());
            }
            var lines = new PrettyPrinter(function, result.getCCodeMarkup(), null).getLines();
            if (lines.isEmpty() || lines.size() > MAX_SOURCE_LINES) {
                throw new IllegalStateException("Ghidra pseudocode is empty or exceeds the line limit.");
            }
            var source = new StringBuilder();
            var locations = new ArrayList<Location>();
            int lineNumber = 0;
            int sourceBytes = 0;
            for (var line : lines) {
                monitor.checkCancelled();
                lineNumber++;
                String text = PrettyPrinter.getText(line);
                if (text.indexOf('\n') >= 0 || text.indexOf('\r') >= 0) {
                    throw new IllegalStateException("Ghidra printed a newline within a source line.");
                }
                sourceBytes += text.getBytes(StandardCharsets.UTF_8).length + 1;
                if (sourceBytes > MAX_SOURCE_BYTES) {
                    throw new IllegalStateException("Ghidra pseudocode exceeds the byte limit.");
                }
                if (lineNumber > 1) source.append('\n');
                source.append(text);
                for (var token : line.getAllTokens()) {
                    Address anchor = token.getMinAddress();
                    if (anchor == null || !anchor.getAddressSpace().equals(base.getAddressSpace()) ||
                        anchor.compareTo(base) <= 0 || !function.getBody().contains(anchor) ||
                        !executable.contains(anchor) || listing.getInstructionAt(anchor) == null) {
                        continue;
                    }
                    long offset = anchor.subtract(base);
                    if (offset <= 0xffffffffL) {
                        locations.add(new Location(lineNumber, offset));
                        break;
                    }
                }
            }
            var warnings = new ArrayList<String>();
            if (analysisTimeoutOccurred()) warnings.add("Ghidra auto-analysis reached its time limit.");
            if (result.getErrorMessage() != null && !result.getErrorMessage().isBlank()) {
                String message = result.getErrorMessage().strip().replace("\r", "");
                int length = message.codePointCount(0, message.length());
                warnings.add(length > 1024 ? message.substring(0, message.offsetByCodePoints(0, 1024)) : message);
            }
            return new Decompilation("aletheia-backend-decompilation", 1, "ghidra", Application.getApplicationVersion(),
                hash.toLowerCase(Locale.ROOT), machine, rva, function.getName(), source.toString(),
                locations, warnings, boundary);
        } finally {
            decompiler.dispose();
        }
    }

    private static Entry evidence(Function function, long rva, int pointerWidth) {
        SourceType symbol = function.getSymbol().getSource();
        String name = symbol == SourceType.DEFAULT ? null : function.getName();
        if (name != null && !NAME.matcher(name).matches()) {
            name = null;
        }
        SourceType source = function.getSignatureSource();
        if (source == SourceType.DEFAULT && name == null) {
            return null;
        }
        String prototype = source == SourceType.DEFAULT ? null : function.getPrototypeString(true, true);
        if (prototype != null && prototype.codePointCount(0, prototype.length()) > 512) {
            prototype = prototype.substring(0, prototype.offsetByCodePoints(0, 511)) + "…";
        }
        Signature mapped = source == SourceType.DEFAULT ? null : signature(function, pointerWidth);
        return new Entry(rva, name, name == null ? null : symbol.name().toLowerCase(Locale.ROOT), mapped,
            source == SourceType.DEFAULT ? null : source.name().toLowerCase(Locale.ROOT), prototype,
            source != SourceType.DEFAULT && mapped == null ? "unsupported_signature" : null);
    }

    private static Signature signature(Function function, int pointerWidth) {
        String convention = function.getCallingConventionName();
        boolean supportedConvention = "default".equals(convention) ||
            (pointerWidth == 8 ? "__fastcall".equals(convention) : "__cdecl".equals(convention));
        if (!supportedConvention || function.hasVarArgs() || function.hasCustomVariableStorage() ||
            function.getAutoParameterCount() != 0 || function.getParameterCount() > 16) {
            return null;
        }
        String result = type(function.getReturnType(), pointerWidth, 0);
        if (result == null) {
            return null;
        }
        var parameters = new ArrayList<Argument>();
        var names = new HashSet<String>();
        for (Parameter parameter : function.getParameters()) {
            String ty = type(parameter.getDataType(), pointerWidth, 0);
            String name = parameter.getName();
            if (ty == null || "void".equals(ty) || name == null ||
                !PARAMETER.matcher(name).matches() || !names.add(name)) {
                return null;
            }
            parameters.add(new Argument(name, ty));
        }
        return new Signature(result, parameters);
    }

    private static String type(DataType value, int pointerWidth, int depth) {
        DataType data = value instanceof TypeDef alias ? alias.getBaseDataType() : value;
        if (data instanceof Pointer pointer) {
            if (depth == 2 || pointer.getLength() != pointerWidth || pointer.getDataType() == null) {
                return null;
            }
            String inner = type(pointer.getDataType(), pointerWidth, depth + 1);
            return inner == null ? null : inner + "*";
        }
        if (data instanceof VoidDataType) return "void";
        if (data instanceof BooleanDataType) return "bool";
        if (data instanceof CharDataType character && character.getLength() == 1) return "char";
        if (data instanceof AbstractIntegerDataType integer) {
            return switch (integer.getLength()) {
                case 1, 2, 4, 8 -> (integer.isSigned() ? "int" : "uint") + 8 * integer.getLength() + "_t";
                default -> null;
            };
        }
        if (data instanceof AbstractFloatDataType floating) {
            return switch (floating.getLength()) {
                case 4 -> "float";
                case 8 -> "double";
                default -> null;
            };
        }
        return null;
    }
}

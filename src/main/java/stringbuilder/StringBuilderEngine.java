package stringbuilder;

import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;

import ghidra.app.decompiler.*;
import ghidra.app.decompiler.parallel.*;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.listing.*;
import ghidra.program.model.pcode.HighFunction;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;
import stringbuilder.StringCandidate.Evidence;

/**
 * Drives the whole operation: decompile functions in parallel, collect candidates, resolve
 * conflicts and create {@code char[n]} arrays where the bytes are still undefined.
 */
public class StringBuilderEngine {

	private final Program program;
	private final StringBuilderOptions opts;

	public StringBuilderEngine(Program program, StringBuilderOptions opts) {
		this.program = program;
		this.opts = opts;
	}

	/** One applied (or, in preview mode, would-be-applied) string. */
	public record Created(Address address, int length, Evidence evidence, String function,
			Address opAddress, String text) {}

	/** A candidate skipped because something is already defined there. */
	public record Existing(Address address, int length, String existing, Evidence evidence,
			String function) {}

	public static class Result {
		public int functions;
		public int decompileFailures;
		public int candidates;
		public int uniqueAddresses;
		public int invalid;
		public int subsumed;
		public int blocked;
		public final List<Created> created = new ArrayList<>();
		public final List<Existing> alreadyDefined = new ArrayList<>();
		public final List<String> errors = new ArrayList<>();
		public boolean preview;

		public String summary() {
			return String.format(
				"%s %d char arrays from %d functions (%d decompile failures).%n" +
					"Candidates: %d (%d distinct addresses); already defined: %d; " +
					"overlapping a stronger candidate: %d; blocked by code/other data: %d; " +
					"not text: %d.",
				preview ? "Would create" : "Created", created.size(), functions,
				decompileFailures, candidates, uniqueAddresses, alreadyDefined.size(), subsumed,
				blocked, invalid);
		}
	}

	/**
	 * Analyze the given functions and apply the results. Starts its own transaction (nested
	 * if one is already open, e.g. from a script).
	 */
	public Result run(Collection<Function> functions, TaskMonitor monitor) throws Exception {
		Result result = new Result();
		result.preview = opts.previewOnly;

		List<Function> todo = new ArrayList<>();
		for (Function f : functions) {
			if (!f.isExternal() && !f.isThunk()) {
				todo.add(f);
			}
		}
		result.functions = todo.size();

		List<StringCandidate> all = collect(todo, result, monitor);
		result.candidates = all.size();
		monitor.checkCancelled();

		List<StringCandidate> best = consolidate(all);
		result.uniqueAddresses = best.size();

		if (opts.previewOnly) {
			apply(best, result, monitor);
			return result;
		}
		int tx = program.startTransaction("Build strings from p-code");
		boolean commit = false;
		try {
			apply(best, result, monitor);
			commit = true;
		}
		finally {
			program.endTransaction(tx, commit);
		}
		return result;
	}

	// ---------------------------------------------------------------------------------------

	private List<StringCandidate> collect(List<Function> funcs, Result result, TaskMonitor monitor)
			throws Exception {
		PcodeStringFinder finder = new PcodeStringFinder(program, opts);
		AtomicInteger failures = new AtomicInteger();

		DecompileConfigurer configurer = decompiler -> {
			DecompileOptions o = new DecompileOptions();
			o.grabFromProgram(program);
			o.setRespectReadOnly(!opts.ignoreReadOnly);
			decompiler.setOptions(o);
			decompiler.toggleCCode(false);
			decompiler.toggleSyntaxTree(true);
			decompiler.setSimplificationStyle("decompile");
		};

		DecompilerCallback<List<StringCandidate>> callback =
			new DecompilerCallback<>(program, configurer) {
				@Override
				public List<StringCandidate> process(DecompileResults r, TaskMonitor m) {
					HighFunction hf = r == null ? null : r.getHighFunction();
					if (hf == null) {
						failures.incrementAndGet();
						return List.of();
					}
					try {
						return finder.find(hf);
					}
					catch (RuntimeException e) {
						failures.incrementAndGet();
						synchronized (result.errors) {
							result.errors.add(hf.getFunction().getName() + ": " + e);
						}
						return List.of();
					}
				}
			};
		callback.setTimeout(opts.decompilerTimeoutSecs);

		List<StringCandidate> all = new ArrayList<>();
		try {
			monitor.setMessage("Decompiling " + funcs.size() + " functions");
			List<List<StringCandidate>> lists =
				ParallelDecompiler.decompileFunctions(callback, funcs, monitor);
			for (List<StringCandidate> l : lists) {
				if (l != null) {
					all.addAll(l);
				}
			}
		}
		finally {
			callback.dispose();
		}
		result.decompileFailures = failures.get();
		return all;
	}

	/**
	 * Keep one candidate per start address: highest confidence, then longest (a literal used
	 * whole and as a prefix slice yields both lengths; the whole literal is the longer one).
	 * Returned in processing order: confidence desc, length desc, address asc.
	 */
	private static List<StringCandidate> consolidate(List<StringCandidate> all) {
		Map<Address, StringCandidate> best = new HashMap<>();
		for (StringCandidate c : all) {
			best.merge(c.address(), c, (x, y) -> better(x, y) ? x : y);
		}
		List<StringCandidate> list = new ArrayList<>(best.values());
		list.sort(Comparator
				.comparingInt((StringCandidate c) -> -c.evidence().confidence)
				.thenComparingInt(c -> -c.length())
				.thenComparing(StringCandidate::address));
		return list;
	}

	private static boolean better(StringCandidate x, StringCandidate y) {
		if (x.evidence().confidence != y.evidence().confidence) {
			return x.evidence().confidence > y.evidence().confidence;
		}
		return x.length() >= y.length();
	}

	// ---------------------------------------------------------------------------------------

	private enum Existence {
		FREE, SAME, STRINGS, BLOCKED
	}

	private void apply(List<StringCandidate> cands, Result result, TaskMonitor monitor)
			throws CancelledException {
		Listing listing = program.getListing();
		StringValidator validator = new StringValidator(program.getMemory(), opts);
		AddressSet claimed = new AddressSet();

		monitor.initialize(cands.size(), "Creating strings");
		for (StringCandidate c : cands) {
			monitor.increment();
			Address a = c.address();
			boolean weak = c.evidence().isTrimmable();
			int len = validator.validate(a, c.length(), weak);
			if (len < 0) {
				result.invalid++;
				continue;
			}

			// Overlap with something we created/accepted this run?
			AddressSet range = range(a, len);
			if (range == null) {
				result.invalid++;
				continue;
			}
			if (claimed.intersects(range)) {
				Address firstHit = claimed.intersect(range).getMinAddress();
				if (!weak || firstHit.equals(a)) {
					result.subsumed++;
					continue;
				}
				len = validator.validate(a, (int) firstHit.subtract(a), true);
				range = len < 0 ? null : range(a, len);
				if (range == null || claimed.intersects(range)) {
					result.subsumed++;
					continue;
				}
			}

			List<Data> conflicts = new ArrayList<>();
			Existence ex = existence(listing, a, len, conflicts);
			switch (ex) {
				case BLOCKED -> {
					result.blocked++;
					continue;
				}
				case SAME -> {
					result.alreadyDefined.add(existing(c, len, conflicts));
					claimed.add(range);
					continue;
				}
				case STRINGS -> {
					if (!opts.replaceConflictingStrings) {
						result.alreadyDefined.add(existing(c, len, conflicts));
						continue;
					}
				}
				case FREE -> {
					// create below
				}
			}

			String text = preview(a, len);
			if (!opts.previewOnly) {
				try {
					for (Data d : conflicts) {
						listing.clearCodeUnits(d.getMinAddress(), d.getMaxAddress(), false);
					}
					DataType dt = new ArrayDataType(CharDataType.dataType, len, 1,
						program.getDataTypeManager());
					DataUtilities.createData(program, a, dt, len,
						ClearDataMode.CLEAR_ALL_UNDEFINED_CONFLICT_DATA);
				}
				catch (CodeUnitInsertionException | RuntimeException e) {
					result.blocked++;
					result.errors.add(a + ": " + e.getMessage());
					continue;
				}
			}
			claimed.add(range);
			result.created.add(
				new Created(a, len, c.evidence(), c.function(), c.opAddress(), text));
		}
		result.created.sort(Comparator.comparing(Created::address));
		result.alreadyDefined.sort(Comparator.comparing(Existing::address));
	}

	private Existing existing(StringCandidate c, int len, List<Data> conflicts) {
		StringBuilder sb = new StringBuilder();
		for (Data d : conflicts) {
			if (sb.length() > 0) {
				sb.append(", ");
			}
			sb.append(d.getDataType().getDisplayName()).append(" @ ").append(d.getMinAddress());
		}
		return new Existing(c.address(), len, sb.toString(), c.evidence(), c.function());
	}

	/**
	 * Classify what is already in the listing over [a, a+len).
	 */
	private static Existence existence(Listing listing, Address a, int len, List<Data> out) {
		Address end = a.add(len - 1);
		AddressSet set = new AddressSet(a, end);
		if (listing.getInstructionContaining(a) != null ||
			listing.getInstructions(set, true).hasNext()) {
			return Existence.BLOCKED;
		}
		Map<Address, Data> found = new TreeMap<>();
		Data containing = listing.getDefinedDataContaining(a);
		if (containing != null && !Undefined.isUndefined(containing.getDataType())) {
			found.put(containing.getMinAddress(), containing);
		}
		DataIterator it = listing.getDefinedData(set, true);
		while (it.hasNext()) {
			Data d = it.next();
			if (!Undefined.isUndefined(d.getDataType())) {
				found.put(d.getMinAddress(), d);
			}
		}
		if (found.isEmpty()) {
			return Existence.FREE;
		}
		out.addAll(found.values());
		for (Data d : out) {
			if (!isStringish(d)) {
				return Existence.BLOCKED;
			}
		}
		if (out.size() == 1) {
			Data d = out.get(0);
			if (d.getMinAddress().equals(a) && d.getLength() >= len) {
				return Existence.SAME; // an existing string already starts here and covers it
			}
		}
		return Existence.STRINGS;
	}

	private static boolean isStringish(Data d) {
		return StringDataInstance.isString(d) ||
			StringDataInstance.isStringDataType(d.getDataType());
	}

	private AddressSet range(Address a, int len) {
		try {
			return new AddressSet(a, a.addNoWrap(len - 1));
		}
		catch (AddressOverflowException e) {
			return null;
		}
	}

	private String preview(Address a, int len) {
		int n = Math.min(len, 80);
		byte[] b = new byte[n];
		try {
			n = program.getMemory().getBytes(a, b, 0, n);
		}
		catch (Exception e) {
			return "";
		}
		String s = new String(b, 0, n, java.nio.charset.StandardCharsets.UTF_8);
		StringBuilder sb = new StringBuilder();
		for (char ch : s.toCharArray()) {
			switch (ch) {
				case '\0' -> sb.append("\\0");
				case '\n' -> sb.append("\\n");
				case '\r' -> sb.append("\\r");
				case '\t' -> sb.append("\\t");
				case 0x1b -> sb.append("\\e");
				default -> sb.append(ch);
			}
		}
		if (len > n) {
			sb.append("...");
		}
		return sb.toString();
	}
}

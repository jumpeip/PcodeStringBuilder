package stringbuilder;

import java.util.*;

import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.ReferenceManager;
import stringbuilder.StringCandidate.Evidence;

/**
 * Walks the high p-code of one decompiled function and pairs string pointers with the lengths
 * the code uses for them.
 * <p>
 * Evidence recognised (strongest first):
 * <ul>
 * <li>{@code CALL f(.., ptr, len, ..)} &ndash; length passed right after the pointer
 * (Rust/Go/C++ string_view, write/send/memcpy/memcmp/strncmp style calls).</li>
 * <li>{@code ptr} stored at {@code X} and a constant stored at {@code X+ptrSize} (fat pointers
 * built on the stack or in a struct: Rust {@code &str}/{@code String}, Go strings, etc.), or
 * the reverse {@code {len, ptr}} layout.</li>
 * <li>{@code CALL f(.., ptr, x, len, ..)} &ndash; e.g. {@code memcmp(lit, buf, n)}.</li>
 * <li>{@code PIECE(len, ptr)} &ndash; (ptr,len) returned in a register pair.</li>
 * <li>Loads that read the string bytes (an inlined memcpy of a literal); the union of the
 * byte ranges read is used as the length.</li>
 * </ul>
 * Pointer/length pairs selected through a phi ({@code MULTIEQUAL}) are matched input by input,
 * which covers the common {@code match x { A => "foo", B => "quux" }} pattern.
 * <p>
 * Instances are thread-safe for concurrent {@link #find(HighFunction)} calls (they only read
 * the program).
 */
public class PcodeStringFinder {

	private static final int MAX_DEPTH = 12;
	private static final int MAX_PHI_DEPTH = 3;
	private static final String STACK_KEY = "stack";

	private final Memory memory;
	private final Listing listing;
	private final ReferenceManager refs;
	private final AddressSpace dataSpace;
	private final int ptrSize;
	private final Register stackPointer;
	private final StringBuilderOptions opts;
	private final StringValidator validator;

	public PcodeStringFinder(Program program, StringBuilderOptions opts) {
		this.opts = opts;
		this.memory = program.getMemory();
		this.listing = program.getListing();
		this.refs = program.getReferenceManager();
		this.dataSpace = program.getLanguage().getDefaultDataSpace();
		this.ptrSize = dataSpace.getPointerSize();
		this.stackPointer = program.getCompilerSpec().getStackPointer();
		this.validator = new StringValidator(memory, opts);
	}

	/** A value written to a memory location (stack slot, global, or base+offset). */
	private record Write(Varnode value, Address opAddr) {}

	/** A byte range read from memory; referenced = an existing reference targets start. */
	private record Read(Address start, int length, Address opAddr, boolean referenced) {}

	/** Per-function scratch state. */
	private final class Ctx {
		final String fn;
		final List<StringCandidate> out = new ArrayList<>();
		final Map<String, TreeMap<Long, List<Write>>> writes = new HashMap<>();
		final List<Read> reads = new ArrayList<>();

		Ctx(String fn) {
			this.fn = fn;
		}

		void add(Address a, long len, Evidence ev, Address opAddr) {
			if (len >= 1 && len <= opts.maxLength) {
				out.add(new StringCandidate(a, (int) len, ev, fn, opAddr));
			}
		}

		void write(String key, long off, Varnode value, Address opAddr) {
			writes.computeIfAbsent(key, k -> new TreeMap<>())
					.computeIfAbsent(off, k -> new ArrayList<>())
					.add(new Write(value, opAddr));
		}
	}

	/**
	 * Find string candidates in one decompiled function.
	 */
	public List<StringCandidate> find(HighFunction hf) {
		Ctx ctx = new Ctx(hf.getFunction().getName(true));
		Iterator<PcodeOpAST> it = hf.getPcodeOps();
		while (it.hasNext()) {
			PcodeOpAST op = it.next();
			Address opAddr = op.getSeqnum().getTarget();
			switch (op.getOpcode()) {
				case PcodeOp.CALL, PcodeOp.CALLIND, PcodeOp.CALLOTHER -> handleCall(op, ctx);
				case PcodeOp.PIECE -> handlePiece(op, ctx);
				case PcodeOp.STORE -> handleStore(op, ctx);
				case PcodeOp.LOAD -> handleLoad(op, ctx);
				default -> {
					// nothing op-specific
				}
			}
			recordDirectWrite(op, ctx, opAddr);
			if (opts.useLoadEvidence) {
				recordDirectReads(op, ctx, opAddr);
			}
		}
		pairWrites(ctx);
		if (opts.useLoadEvidence) {
			mergeReads(ctx);
		}
		return ctx.out;
	}

	// ---------------------------------------------------------------------------------------
	// Op handlers
	// ---------------------------------------------------------------------------------------

	private void handleCall(PcodeOp op, Ctx ctx) {
		// For CALL/CALLIND input0 is the target, for CALLOTHER the userop index;
		// arguments start at slot 1 in all three cases.
		int n = op.getNumInputs();
		Address at = op.getSeqnum().getTarget();
		for (int i = 1; i + 1 < n; i++) {
			Varnode p = op.getInput(i);
			int before = ctx.out.size();
			tryPair(p, op.getInput(i + 1), Evidence.CALL_ARG_NEXT, at, ctx, 0);
			if (ctx.out.size() > before) {
				continue;
			}
			if (i + 2 < n && resolveConst(op.getInput(i + 1), 0) == null) {
				tryPair(p, op.getInput(i + 2), Evidence.CALL_ARG_SKIP, at, ctx, 0);
			}
		}
	}

	private void handlePiece(PcodeOp op, Ctx ctx) {
		Varnode hi = op.getInput(0);
		Varnode lo = op.getInput(1);
		if (lo.getSize() == ptrSize) {
			tryPair(lo, hi, Evidence.PIECE, op.getSeqnum().getTarget(), ctx, 0);
		}
	}

	private void handleStore(PcodeOp op, Ctx ctx) {
		// STORE space, ptr, value
		BaseOffset bo = decompose(op.getInput(1));
		if (bo != null) {
			ctx.write(bo.key, bo.offset, op.getInput(2), op.getSeqnum().getTarget());
		}
	}

	private void handleLoad(PcodeOp op, Ctx ctx) {
		if (!opts.useLoadEvidence || op.getOutput() == null) {
			return;
		}
		Address a = resolvePtr(op.getInput(1), 0);
		if (a != null) {
			ctx.reads.add(new Read(a, op.getOutput().getSize(), op.getSeqnum().getTarget(), true));
		}
	}

	/** Writes whose output varnode is itself a stack slot or a global. */
	private void recordDirectWrite(PcodeOp op, Ctx ctx, Address opAddr) {
		Varnode out = op.getOutput();
		if (out == null) {
			return;
		}
		Address a = out.getAddress();
		Varnode value = op.getOpcode() == PcodeOp.COPY ? op.getInput(0) : out;
		if (a.isStackAddress()) {
			ctx.write(STACK_KEY, a.getOffset(), value, opAddr);
		}
		else if (a.isMemoryAddress() && !out.isConstant()) {
			ctx.write(a.getAddressSpace().getName(), a.getOffset(), value, opAddr);
		}
	}

	/** Inputs that are direct reads of global memory (e.g. MOVUPS xmm0,[literal]). */
	private void recordDirectReads(PcodeOp op, Ctx ctx, Address opAddr) {
		if (op.getOpcode() == PcodeOp.MULTIEQUAL || op.getOpcode() == PcodeOp.INDIRECT) {
			return;
		}
		for (Varnode in : op.getInputs()) {
			if (in == null || in.isConstant() || in.isRegister() || in.isUnique()) {
				continue;
			}
			Address a = in.getAddress();
			// The decompiler splits wide copies into pieces that need not start at a
			// referenced address; a merged range only needs one referenced piece.
			if (a.isMemoryAddress() && a.getAddressSpace() == dataSpace && isValidTarget(a)) {
				ctx.reads.add(new Read(a, in.getSize(), opAddr, refs.hasReferencesTo(a)));
			}
		}
	}

	// ---------------------------------------------------------------------------------------
	// Pairing
	// ---------------------------------------------------------------------------------------

	/**
	 * Try to pair a pointer varnode with a length varnode.
	 * <ol>
	 * <li>both resolve to constants &rarr; one candidate;</li>
	 * <li>both are phis of the same block &rarr; pair input by input (branchy code);</li>
	 * <li>both are loads indexed by the same value &rarr; walk the ptr/len tables;</li>
	 * <li>otherwise enumerate the possible pointers and lengths (phi inputs, and arithmetic
	 * over boolean conditions as produced by cmov/setcc code) and keep the unique mapping
	 * that yields valid, non-overlapping strings.</li>
	 * </ol>
	 */
	private void tryPair(Varnode pv, Varnode sv, Evidence ev, Address at, Ctx ctx, int phiDepth) {
		if (pv == null || sv == null || phiDepth > MAX_PHI_DEPTH) {
			return;
		}
		Address a = resolvePtr(pv, 0);
		Long n = resolveConst(sv, 0);
		if (a != null && n != null) {
			ctx.add(a, n, ev, at);
			return;
		}
		PcodeOp pd = phiDef(pv);
		PcodeOp sd = phiDef(sv);
		if (pd != null && sd != null && pd.getParent() == sd.getParent() &&
			pd.getNumInputs() == sd.getNumInputs()) {
			// ptr = phi(p0,p1,..); len = phi(l0,l1,..) in the same block -> pair by edge
			for (int i = 0; i < pd.getNumInputs(); i++) {
				tryPair(pd.getInput(i), sd.getInput(i), ev, at, ctx, phiDepth + 1);
			}
			return;
		}
		if (tryTables(pv, sv, at, ctx)) {
			return;
		}
		if (phiDepth > 0) {
			return; // value-set solving is done once, at the top level
		}

		List<Address> ptrs = new ArrayList<>();
		if (!ptrSet(pv, ptrs, 0) || ptrs.isEmpty()) {
			return;
		}
		Set<Long> lens = lenSet(sv);
		if (lens == null || lens.isEmpty()) {
			return;
		}
		if (lens.size() == 1) {
			long len = lens.iterator().next();
			for (Address p : ptrs) {
				ctx.add(p, len, ev, at);
			}
			return;
		}
		if (ptrs.size() == 1) {
			// one literal sliced to several lengths: consolidation keeps the longest
			for (long len : lens) {
				ctx.add(ptrs.get(0), len, Evidence.SELECT, at);
			}
			return;
		}
		long[] mapping = solveMapping(ptrs, new ArrayList<>(lens));
		if (mapping != null) {
			for (int i = 0; i < ptrs.size(); i++) {
				ctx.add(ptrs.get(i), mapping[i], Evidence.SELECT, at);
			}
		}
	}

	// ---------------------------------------------------------------------------------------
	// Value sets (for select/cmov style code)
	// ---------------------------------------------------------------------------------------

	private static final int MAX_SET = 8;
	private static final int MAX_ATOMS = 4;

	/** Flatten phis into the list of constant data addresses they can hold. */
	private boolean ptrSet(Varnode v, List<Address> out, int depth) {
		if (depth > MAX_PHI_DEPTH || out.size() > MAX_SET) {
			return false;
		}
		Address a = resolvePtr(v, 0);
		if (a != null) {
			if (!out.contains(a)) {
				out.add(a);
			}
			return true;
		}
		PcodeOp phi = phiDef(v);
		if (phi == null) {
			return false;
		}
		for (Varnode in : phi.getInputs()) {
			if (!ptrSet(in, out, depth + 1)) {
				return false;
			}
		}
		return true;
	}

	/**
	 * All values a length expression can take, treating boolean sub-expressions (comparisons,
	 * 1-byte values) as free 0/1 variables and phi inputs as alternatives. Null if unknown.
	 */
	private Set<Long> lenSet(Varnode v) {
		Set<Long> out = new TreeSet<>();
		if (!lenSet(v, out, 0)) {
			return null;
		}
		out.removeIf(x -> x < 1 || x > opts.maxLength);
		return out;
	}

	private boolean lenSet(Varnode v, Set<Long> out, int depth) {
		if (depth > MAX_PHI_DEPTH) {
			return false;
		}
		PcodeOp phi = phiDef(v);
		if (phi != null) {
			for (Varnode in : phi.getInputs()) {
				if (!lenSet(in, out, depth + 1)) {
					return false;
				}
			}
			return out.size() <= MAX_SET;
		}
		List<Varnode> atoms = new ArrayList<>();
		if (!collectAtoms(v, atoms, 0)) {
			return false;
		}
		Map<Varnode, Long> env = new HashMap<>();
		for (int bits = 0; bits < (1 << atoms.size()); bits++) {
			for (int i = 0; i < atoms.size(); i++) {
				env.put(atoms.get(i), (long) ((bits >> i) & 1));
			}
			Long val = eval(v, env, 0);
			if (val == null) {
				return false;
			}
			out.add(val);
		}
		return out.size() <= MAX_SET;
	}

	private static boolean isComparison(int opc) {
		return switch (opc) {
			case PcodeOp.INT_EQUAL, PcodeOp.INT_NOTEQUAL, PcodeOp.INT_LESS, PcodeOp.INT_SLESS,
					PcodeOp.INT_LESSEQUAL, PcodeOp.INT_SLESSEQUAL, PcodeOp.INT_CARRY,
					PcodeOp.INT_SCARRY, PcodeOp.INT_SBORROW, PcodeOp.FLOAT_EQUAL,
					PcodeOp.FLOAT_NOTEQUAL, PcodeOp.FLOAT_LESS, PcodeOp.FLOAT_LESSEQUAL,
					PcodeOp.FLOAT_NAN ->
				true;
			default -> false;
		};
	}

	private static boolean isEvaluable(int opc) {
		return switch (opc) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT, PcodeOp.INT_ADD,
					PcodeOp.INT_SUB, PcodeOp.INT_MULT, PcodeOp.INT_AND, PcodeOp.INT_OR,
					PcodeOp.INT_XOR, PcodeOp.INT_LEFT, PcodeOp.INT_RIGHT, PcodeOp.INT_2COMP,
					PcodeOp.INT_NEGATE, PcodeOp.BOOL_NEGATE, PcodeOp.BOOL_AND, PcodeOp.BOOL_OR,
					PcodeOp.BOOL_XOR ->
				true;
			default -> false;
		};
	}

	/** Find the free boolean leaves of an arithmetic expression; false if not evaluable. */
	private boolean collectAtoms(Varnode v, List<Varnode> atoms, int depth) {
		if (v.isConstant()) {
			return true;
		}
		if (depth > MAX_DEPTH) {
			return false;
		}
		PcodeOp def = v.getDef();
		boolean atom = (def == null || isComparison(def.getOpcode()) ||
			!isEvaluable(def.getOpcode())) && v.getSize() == 1;
		if (atom || (def != null && isComparison(def.getOpcode()))) {
			if (!atoms.contains(v)) {
				atoms.add(v);
			}
			return atoms.size() <= MAX_ATOMS;
		}
		if (def == null || !isEvaluable(def.getOpcode())) {
			return false;
		}
		for (Varnode in : def.getInputs()) {
			if (!collectAtoms(in, atoms, depth + 1)) {
				return false;
			}
		}
		return true;
	}

	private Long eval(Varnode v, Map<Varnode, Long> env, int depth) {
		if (v.isConstant()) {
			return mask(v.getOffset(), v.getSize());
		}
		Long bound = env.get(v);
		if (bound != null) {
			return bound;
		}
		PcodeOp def = v.getDef();
		if (def == null || depth > MAX_DEPTH) {
			return null;
		}
		int size = v.getSize();
		Long x = eval(def.getInput(0), env, depth + 1);
		if (x == null) {
			return null;
		}
		int opc = def.getOpcode();
		switch (opc) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT:
				return mask(x, size);
			case PcodeOp.INT_SEXT: {
				int bits = def.getInput(0).getSize() * 8;
				long sx = bits >= 64 ? x : (x << (64 - bits)) >> (64 - bits);
				return mask(sx, size);
			}
			case PcodeOp.INT_2COMP:
				return mask(-x, size);
			case PcodeOp.INT_NEGATE:
				return mask(~x, size);
			case PcodeOp.BOOL_NEGATE:
				return x == 0 ? 1L : 0L;
			default:
				break;
		}
		if (def.getNumInputs() < 2) {
			return null;
		}
		Long y = eval(def.getInput(1), env, depth + 1);
		if (y == null) {
			return null;
		}
		return switch (opc) {
			case PcodeOp.INT_ADD -> mask(x + y, size);
			case PcodeOp.INT_SUB -> mask(x - y, size);
			case PcodeOp.INT_MULT -> mask(x * y, size);
			case PcodeOp.INT_AND, PcodeOp.BOOL_AND -> mask(x & y, size);
			case PcodeOp.INT_OR, PcodeOp.BOOL_OR -> mask(x | y, size);
			case PcodeOp.INT_XOR, PcodeOp.BOOL_XOR -> mask(x ^ y, size);
			case PcodeOp.INT_LEFT -> y >= 64 ? 0L : mask(x << y, size);
			case PcodeOp.INT_RIGHT -> y >= 64 ? 0L : mask(x >>> y, size);
			default -> null;
		};
	}

	private static long mask(long v, int size) {
		return size >= 8 ? v : v & ((1L << (size * 8)) - 1);
	}

	/**
	 * Find the unique assignment ptr[i] -> one of lens such that every length is used, every
	 * string validates and no two strings overlap. Null if none or ambiguous.
	 */
	private long[] solveMapping(List<Address> ptrs, List<Long> lens) {
		if (ptrs.size() > 4 || lens.size() > ptrs.size()) {
			return null;
		}
		long[] cur = new long[ptrs.size()];
		List<long[]> solutions = new ArrayList<>();
		assign(ptrs, lens, 0, cur, solutions);
		return solutions.size() == 1 ? solutions.get(0) : null;
	}

	private void assign(List<Address> ptrs, List<Long> lens, int i, long[] cur,
			List<long[]> solutions) {
		if (solutions.size() > 1) {
			return;
		}
		if (i == ptrs.size()) {
			Set<Long> used = new HashSet<>();
			for (long l : cur) {
				used.add(l);
			}
			if (used.size() == lens.size()) {
				solutions.add(cur.clone());
			}
			return;
		}
		Address p = ptrs.get(i);
		for (long len : lens) {
			if (validator.validate(p, (int) len, false) < 0) {
				continue;
			}
			boolean overlap = false;
			for (int j = 0; j < i && !overlap; j++) {
				overlap = overlaps(ptrs.get(j), cur[j], p, len);
			}
			if (!overlap) {
				cur[i] = len;
				assign(ptrs, lens, i + 1, cur, solutions);
			}
		}
	}

	private static boolean overlaps(Address a, long alen, Address b, long blen) {
		if (!a.getAddressSpace().equals(b.getAddressSpace())) {
			return false;
		}
		long ao = a.getOffset();
		long bo = b.getOffset();
		return ao < bo + blen && bo < ao + alen;
	}

	// ---------------------------------------------------------------------------------------
	// Lookup tables:  ptr = *(P + i*s1 + o1),  len = *(L + i*s2 + o2)
	// ---------------------------------------------------------------------------------------

	private static final int MAX_TABLE_ENTRIES = 512;

	private record Indexed(Address base, Varnode index, long stride, int size) {}

	private boolean tryTables(Varnode pv, Varnode sv, Address at, Ctx ctx) {
		Indexed p = indexedLoad(pv);
		if (p == null || p.size != ptrSize) {
			return false;
		}
		Indexed l = indexedLoad(sv);
		if (l == null || !l.index.equals(p.index) || l.size > 8) {
			return false;
		}
		boolean be = memory.isBigEndian();
		int found = 0;
		for (int k = 0; k < MAX_TABLE_ENTRIES; k++) {
			Address pe = offset(p.base, k * p.stride);
			Address le = offset(l.base, k * l.stride);
			if (pe == null || le == null) {
				break;
			}
			Long pval = readUnsigned(pe, p.size, be);
			Long lval = readUnsigned(le, l.size, be);
			if (pval == null || lval == null || lval < 1 || lval > opts.maxLength) {
				break;
			}
			Address s = constToAddress(pval, false);
			if (s == null) {
				break;
			}
			ctx.add(s, lval, Evidence.TABLE, at);
			found++;
		}
		return found > 0;
	}

	/** v = LOAD(base + index*stride + off) with base a referenced data address. */
	private Indexed indexedLoad(Varnode v) {
		PcodeOp load = strip(v);
		if (load == null || load.getOpcode() != PcodeOp.LOAD) {
			return null;
		}
		int size = load.getOutput().getSize();
		Varnode p = load.getInput(1);
		long off = 0;
		for (int depth = 0; depth < MAX_DEPTH; depth++) {
			PcodeOp d = p.getDef();
			if (d == null) {
				return null;
			}
			switch (d.getOpcode()) {
				case PcodeOp.COPY, PcodeOp.CAST -> p = d.getInput(0);
				case PcodeOp.PTRSUB -> {
					if (!d.getInput(1).isConstant()) {
						return null;
					}
					off += d.getInput(1).getOffset();
					p = d.getInput(0);
				}
				case PcodeOp.PTRADD -> {
					Varnode idx = d.getInput(1);
					Varnode sz = d.getInput(2);
					Address base = resolvePtr(d.getInput(0), 0);
					if (idx.isConstant() || !sz.isConstant() || base == null) {
						return null;
					}
					return scaledIndex(idx, sz.getOffset(), offset(base, off), size);
				}
				case PcodeOp.INT_ADD -> {
					Varnode x = d.getInput(0);
					Varnode y = d.getInput(1);
					if (y.isConstant()) {
						off += y.getOffset();
						p = x;
						continue;
					}
					Address base = resolvePtr(x, 0);
					Varnode scaled = y;
					if (base == null) {
						base = resolvePtr(y, 0);
						scaled = x;
					}
					if (base == null) {
						return null;
					}
					return scaledIndex(scaled, 1, offset(base, off), size);
				}
				default -> {
					return null;
				}
			}
		}
		return null;
	}

	/**
	 * Normalise {@code idx * stride}: fold constant multiplies/shifts of the index into the
	 * stride so {@code PTRADD(b, i, 8)} and {@code PTRADD(b, i*8, 1)} compare equal.
	 */
	private static Indexed scaledIndex(Varnode idx, long stride, Address base, int size) {
		if (base == null) {
			return null;
		}
		for (int i = 0; i < MAX_DEPTH; i++) {
			idx = stripIndex(idx);
			PcodeOp d = idx.getDef();
			if (d == null || !d.getInput(1).isConstant()) {
				break;
			}
			if (d.getOpcode() == PcodeOp.INT_MULT) {
				stride *= d.getInput(1).getOffset();
			}
			else if (d.getOpcode() == PcodeOp.INT_LEFT && d.getInput(1).getOffset() < 32) {
				stride <<= d.getInput(1).getOffset();
			}
			else {
				break;
			}
			idx = d.getInput(0);
		}
		return idx.isConstant() || stride == 0 ? null : new Indexed(base, idx, stride, size);
	}

	/** Strip extensions/copies so both table accesses compare equal on the same index. */
	private static Varnode stripIndex(Varnode v) {
		for (int i = 0; i < MAX_DEPTH; i++) {
			PcodeOp d = v.getDef();
			if (d == null) {
				return v;
			}
			int opc = d.getOpcode();
			if (opc != PcodeOp.COPY && opc != PcodeOp.CAST && opc != PcodeOp.INT_ZEXT &&
				opc != PcodeOp.INT_SEXT) {
				return v;
			}
			v = d.getInput(0);
		}
		return v;
	}

	/** Defining op of v, looking through COPY/CAST and low SUBPIECE. */
	private static PcodeOp strip(Varnode v) {
		for (int i = 0; v != null && i < MAX_DEPTH; i++) {
			PcodeOp d = v.getDef();
			if (d == null) {
				return null;
			}
			boolean lowPiece = d.getOpcode() == PcodeOp.SUBPIECE && d.getInput(1).isConstant() &&
				d.getInput(1).getOffset() == 0;
			if (d.getOpcode() != PcodeOp.COPY && d.getOpcode() != PcodeOp.CAST && !lowPiece) {
				return d;
			}
			v = d.getInput(0);
		}
		return null;
	}

	private Long readUnsigned(Address a, int size, boolean bigEndian) {
		byte[] b = new byte[size];
		try {
			if (memory.getBytes(a, b) != size) {
				return null;
			}
		}
		catch (Exception e) {
			return null;
		}
		long v = 0;
		for (int i = 0; i < size; i++) {
			int idx = bigEndian ? i : size - 1 - i;
			v = (v << 8) | (b[idx] & 0xff);
		}
		return v;
	}

	private void pairWrites(Ctx ctx) {
		for (TreeMap<Long, List<Write>> slots : ctx.writes.values()) {
			for (Map.Entry<Long, List<Write>> e : slots.entrySet()) {
				long off = e.getKey();
				List<Write> after = slots.get(off + ptrSize);
				List<Write> before = slots.get(off - ptrSize);
				if (after == null && before == null) {
					continue;
				}
				for (Write w : e.getValue()) {
					if (!mayBePointer(w.value)) {
						continue;
					}
					if (after != null) {
						for (Write lw : after) {
							tryPair(w.value, lw.value, Evidence.STORE_PAIR, w.opAddr, ctx, 0);
						}
					}
					if (before != null) {
						for (Write lw : before) {
							tryPair(w.value, lw.value, Evidence.STORE_PAIR_REVERSED, w.opAddr,
								ctx, 0);
						}
					}
				}
			}
		}
	}

	/** Merge overlapping/adjacent reads into contiguous ranges; each range is a candidate. */
	private void mergeReads(Ctx ctx) {
		if (ctx.reads.isEmpty()) {
			return;
		}
		List<Read> reads = new ArrayList<>(ctx.reads);
		reads.sort(Comparator.comparing(Read::start));
		Address start = null;
		Address end = null; // exclusive
		Address opAddr = null;
		boolean referenced = false;
		for (Read r : reads) {
			Address rEnd = addOrNull(r.start, r.length);
			if (rEnd == null) {
				continue;
			}
			if (start != null && sameBlock(start, r.start) && r.start.compareTo(end) <= 0) {
				if (rEnd.compareTo(end) > 0) {
					end = rEnd;
				}
				referenced |= r.referenced;
				continue;
			}
			if (start != null && referenced) {
				ctx.add(start, end.subtract(start), Evidence.LOAD, opAddr);
			}
			start = r.start;
			end = rEnd;
			opAddr = r.opAddr;
			referenced = r.referenced;
		}
		if (start != null && referenced) {
			ctx.add(start, end.subtract(start), Evidence.LOAD, opAddr);
		}
	}

	// ---------------------------------------------------------------------------------------
	// Value resolution
	// ---------------------------------------------------------------------------------------

	/**
	 * Resolve a varnode to the constant data address it points at, or null.
	 * Untyped constants must be the target of an existing reference; constants the decompiler
	 * already recognised as global pointers (PTRSUB(0,c)) need not be.
	 */
	Address resolvePtr(Varnode vn, int depth) {
		if (vn == null || depth > MAX_DEPTH) {
			return null;
		}
		if (vn.isConstant()) {
			if (vn.getSize() < Math.min(ptrSize, 4)) {
				return null;
			}
			return constToAddress(vn.getOffset(), true);
		}
		PcodeOp def = vn.getDef();
		if (def == null) {
			return null;
		}
		switch (def.getOpcode()) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT:
				return resolvePtr(def.getInput(0), depth + 1);
			case PcodeOp.PTRSUB: {
				Varnode b = def.getInput(0);
				Varnode c = def.getInput(1);
				if (!c.isConstant()) {
					return null;
				}
				if (b.isConstant() && b.getOffset() == 0) {
					return constToAddress(c.getOffset(), false); // &global
				}
				return offset(resolvePtr(b, depth + 1), c.getOffset());
			}
			case PcodeOp.INT_ADD: {
				Varnode x = def.getInput(0);
				Varnode y = def.getInput(1);
				if (y.isConstant()) {
					return offset(resolvePtr(x, depth + 1), y.getOffset());
				}
				if (x.isConstant()) {
					return offset(resolvePtr(y, depth + 1), x.getOffset());
				}
				return null;
			}
			case PcodeOp.PTRADD: {
				Varnode idx = def.getInput(1);
				Varnode sz = def.getInput(2);
				if (idx.isConstant() && sz.isConstant()) {
					return offset(resolvePtr(def.getInput(0), depth + 1),
						idx.getOffset() * sz.getOffset());
				}
				return null;
			}
			default:
				return null;
		}
	}

	/** Resolve a varnode to a small non-negative constant (a length), or null. */
	Long resolveConst(Varnode vn, int depth) {
		if (vn == null || depth > MAX_DEPTH) {
			return null;
		}
		if (vn.isConstant()) {
			long v = vn.getOffset();
			return v >= 0 ? v : null;
		}
		PcodeOp def = vn.getDef();
		if (def == null) {
			return null;
		}
		return switch (def.getOpcode()) {
			case PcodeOp.COPY, PcodeOp.CAST, PcodeOp.INT_ZEXT, PcodeOp.INT_SEXT -> resolveConst(
				def.getInput(0), depth + 1);
			case PcodeOp.SUBPIECE -> {
				Long x = def.getInput(1).isConstant() && def.getInput(1).getOffset() == 0
						? resolveConst(def.getInput(0), depth + 1)
						: null;
				yield x == null ? null : mask(x, vn.getSize());
			}
			default -> null;
		};
	}

	/** True if the value is, or is a phi over, something resolving to a data pointer. */
	private boolean mayBePointer(Varnode v) {
		if (resolvePtr(v, 0) != null) {
			return true;
		}
		PcodeOp phi = phiDef(v);
		if (phi != null) {
			for (Varnode in : phi.getInputs()) {
				if (resolvePtr(in, 0) != null) {
					return true;
				}
			}
		}
		return false;
	}

	/** The MULTIEQUAL defining v (looking through COPY/CAST), or null. */
	private static PcodeOp phiDef(Varnode v) {
		for (int i = 0; v != null && i < MAX_DEPTH; i++) {
			PcodeOp d = v.getDef();
			if (d == null) {
				return null;
			}
			int opc = d.getOpcode();
			if (opc == PcodeOp.MULTIEQUAL) {
				return d;
			}
			if (opc != PcodeOp.COPY && opc != PcodeOp.CAST) {
				return null;
			}
			v = d.getInput(0);
		}
		return null;
	}

	// ---------------------------------------------------------------------------------------
	// Store address decomposition
	// ---------------------------------------------------------------------------------------

	private record BaseOffset(String key, long offset) {}

	/** Express a STORE pointer as (base identity, constant byte offset). */
	private BaseOffset decompose(Varnode p) {
		long off = 0;
		for (int depth = 0; p != null && depth < MAX_DEPTH; depth++) {
			if (p.isConstant()) {
				return new BaseOffset(dataSpace.getName(), p.getOffset() + off);
			}
			PcodeOp def = p.getDef();
			if (def == null) {
				if (p.isRegister() && stackPointer != null &&
					p.getAddress().equals(stackPointer.getAddress())) {
					return new BaseOffset(STACK_KEY, off); // entry SP == stack space origin
				}
				return new BaseOffset("in:" + p.getAddress() + ":" + p.getSize(), off);
			}
			switch (def.getOpcode()) {
				case PcodeOp.COPY, PcodeOp.CAST -> p = def.getInput(0);
				case PcodeOp.PTRSUB, PcodeOp.INT_ADD -> {
					Varnode x = def.getInput(0);
					Varnode y = def.getInput(1);
					if (y.isConstant()) {
						off += y.getOffset();
						p = x;
					}
					else if (x.isConstant() && def.getOpcode() == PcodeOp.INT_ADD) {
						off += x.getOffset();
						p = y;
					}
					else {
						return identity(p, off);
					}
				}
				case PcodeOp.PTRADD -> {
					Varnode idx = def.getInput(1);
					Varnode sz = def.getInput(2);
					if (!idx.isConstant() || !sz.isConstant()) {
						return identity(p, off);
					}
					off += idx.getOffset() * sz.getOffset();
					p = def.getInput(0);
				}
				case PcodeOp.INT_SUB -> {
					Varnode y = def.getInput(1);
					if (!y.isConstant()) {
						return identity(p, off);
					}
					off -= y.getOffset();
					p = def.getInput(0);
				}
				default -> {
					return identity(p, off);
				}
			}
		}
		return null;
	}

	private static BaseOffset identity(Varnode p, long off) {
		if (p instanceof VarnodeAST ast) {
			return new BaseOffset("vn:" + ast.getUniqueId(), off);
		}
		return null;
	}

	// ---------------------------------------------------------------------------------------
	// Address helpers
	// ---------------------------------------------------------------------------------------

	private Address constToAddress(long value, boolean requireReference) {
		if (value == 0) {
			return null;
		}
		Address a;
		try {
			a = dataSpace.getTruncatedAddress(value, true);
		}
		catch (RuntimeException e) {
			return null;
		}
		if (a.getAddressableWordOffset() != value) {
			return null; // value does not fit the space; truncation would alias
		}
		if (!isValidTarget(a)) {
			return null;
		}
		if (requireReference && !refs.hasReferencesTo(a)) {
			return null;
		}
		return a;
	}

	private Address offset(Address base, long off) {
		if (base == null) {
			return null;
		}
		try {
			Address a = base.addNoWrap(off);
			return isValidTarget(a) ? a : null;
		}
		catch (AddressOverflowException | RuntimeException e) {
			return null;
		}
	}

	private static Address addOrNull(Address a, long n) {
		try {
			return a.addNoWrap(n);
		}
		catch (AddressOverflowException e) {
			return null;
		}
	}

	private boolean isValidTarget(Address a) {
		MemoryBlock b = memory.getBlock(a);
		return b != null && b.isInitialized() && listing.getInstructionContaining(a) == null;
	}

	private boolean sameBlock(Address a, Address b) {
		MemoryBlock blk = memory.getBlock(a);
		return blk != null && blk.contains(b);
	}
}

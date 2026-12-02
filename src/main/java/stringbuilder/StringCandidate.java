package stringbuilder;

import ghidra.program.model.address.Address;

/**
 * A (start address, length) pair recovered from p-code, plus where it came from.
 */
public record StringCandidate(Address address, int length, Evidence evidence, String function,
		Address opAddress) {

	/** Kind of p-code evidence that produced the length. Higher confidence wins conflicts. */
	public enum Evidence {
		/** call(..., ptr, len, ...) : length is the argument right after the pointer. */
		CALL_ARG_NEXT(4, "call(ptr,len)"),
		/** ptr written at X, constant written at X+ptrSize (Rust &str/String, Go string, ...). */
		STORE_PAIR(4, "store {ptr,len}"),
		/** call(..., ptr, x, len, ...) : e.g. strncmp(lit, buf, n), memcmp(lit, buf, n). */
		CALL_ARG_SKIP(3, "call(ptr,_,len)"),
		/** constant written at X, ptr written at X+ptrSize ({len,ptr} layouts). */
		STORE_PAIR_REVERSED(3, "store {len,ptr}"),
		/** PIECE(len, ptr): two-register (ptr,len) return value. */
		PIECE(3, "piece(len:ptr)"),
		/** ptr = TABLE_P[i], len = TABLE_L[i] (or TABLE[i].ptr / TABLE[i].len). */
		TABLE(3, "ptr/len table"),
		/**
		 * ptr and len chosen by the same condition (cmov/setcc arithmetic); the only
		 * ptr-to-len mapping giving valid, non-overlapping strings.
		 */
		SELECT(2, "select(ptr,len)"),
		/** Union of loads that read the string bytes (inlined memcpy of a literal). */
		LOAD(1, "inline loads");

		public final int confidence;
		public final String label;

		Evidence(int confidence, String label) {
			this.confidence = confidence;
			this.label = label;
		}

		/** Weak evidence may be trimmed to fit between stronger candidates. */
		public boolean isTrimmable() {
			return this == LOAD;
		}
	}

	public StringCandidate withLength(int newLength) {
		return new StringCandidate(address, newLength, evidence, function, opAddress);
	}

	@Override
	public String toString() {
		return address + " len=" + length + " [" + evidence.label + " in " + function + " @ " +
			opAddress + "]";
	}
}

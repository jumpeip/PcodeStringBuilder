package stringbuilder;

import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;

/**
 * Checks that the bytes covered by a candidate look like text, and finalises the length
 * (NUL handling).
 */
public class StringValidator {

	private final Memory memory;
	private final StringBuilderOptions opts;

	public StringValidator(Memory memory, StringBuilderOptions opts) {
		this.memory = memory;
		this.opts = opts;
	}

	/**
	 * @param a start address
	 * @param len length from p-code
	 * @param cutAtNul true for weak (load) evidence: a NUL inside the range ends the string
	 * @return the final array length (may include one NUL terminator), or -1 if not text
	 */
	public int validate(Address a, int len, boolean cutAtNul) {
		if (len < 1 || len > opts.maxLength) {
			return -1;
		}
		MemoryBlock block = memory.getBlock(a);
		if (block == null || !block.isInitialized()) {
			return -1;
		}
		long avail = block.getEnd().subtract(a) + 1;
		if (len > avail) {
			return -1;
		}
		int want = (int) Math.min(len + 1L, avail);
		byte[] b = new byte[want];
		int got;
		try {
			got = memory.getBytes(a, b, 0, want);
		}
		catch (Exception e) {
			return -1;
		}
		if (got < len) {
			return -1;
		}

		if (cutAtNul) {
			for (int i = 0; i < len; i++) {
				if (b[i] == 0) {
					len = i + 1;
					break;
				}
			}
		}

		int content = (b[len - 1] == 0) ? len - 1 : len;
		int chars = countTextChars(b, content);
		if (chars < 0 || chars < opts.minLength) {
			return -1;
		}
		if (content == len && opts.includeFollowingNul && got > len && b[len] == 0) {
			len++;
		}
		return len;
	}

	/**
	 * @return number of characters in b[0..n) if it is all printable text (with at least one
	 *         non-whitespace char), else -1
	 */
	private int countTextChars(byte[] b, int n) {
		int chars = 0;
		boolean visible = false;
		int i = 0;
		while (i < n) {
			int c = b[i] & 0xff;
			if (c < 0x80) {
				if (c >= 0x21 && c <= 0x7e) {
					visible = true;
				}
				else if (c != ' ' && c != '\t' && c != '\n' && c != '\r' && c != 0x1b) {
					return -1;
				}
				i++;
			}
			else {
				if (!opts.allowUtf8) {
					return -1;
				}
				int extra;
				int min;
				if ((c & 0xe0) == 0xc0) {
					extra = 1;
					min = 0x80;
				}
				else if ((c & 0xf0) == 0xe0) {
					extra = 2;
					min = 0x800;
				}
				else if ((c & 0xf8) == 0xf0) {
					extra = 3;
					min = 0x10000;
				}
				else {
					return -1;
				}
				if (i + extra >= n) {
					return -1; // truncated sequence
				}
				int cp = c & (0x3f >> extra);
				for (int k = 1; k <= extra; k++) {
					int cc = b[i + k] & 0xff;
					if ((cc & 0xc0) != 0x80) {
						return -1;
					}
					cp = (cp << 6) | (cc & 0x3f);
				}
				if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) {
					return -1;
				}
				visible = true;
				i += extra + 1;
			}
			chars++;
		}
		return visible ? chars : -1;
	}
}

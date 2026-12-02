package stringbuilder;

import ghidra.framework.options.Options;

/**
 * User-tunable settings for the p-code string builder. Shared by the plugin (backed by tool
 * options) and the headless script (backed by script arguments).
 */
public class StringBuilderOptions {

	public static final String CATEGORY = "P-code String Builder";

	static final String OPT_MIN_LENGTH = "Minimum String Length";
	static final String OPT_MAX_LENGTH = "Maximum String Length";
	static final String OPT_ALLOW_UTF8 = "Allow UTF-8 Characters";
	static final String OPT_INCLUDE_NUL = "Include Following NUL Terminator";
	static final String OPT_USE_LOADS = "Use Inline Load Evidence";
	static final String OPT_IGNORE_READONLY = "Decompile Ignoring Read-Only Flags";
	static final String OPT_REPLACE_STRINGS = "Replace Conflicting String Data";
	static final String OPT_TIMEOUT = "Decompiler Timeout (seconds)";
	static final String OPT_PREVIEW = "Preview Only (create nothing)";

	/** Minimum number of characters (not counting a NUL terminator). */
	public int minLength = 2;
	/** Lengths from p-code above this are treated as noise. */
	public int maxLength = 4096;
	/** Accept well-formed multi-byte UTF-8 sequences as printable. */
	public boolean allowUtf8 = true;
	/** If the byte right after the recovered length is NUL, include it in the array. */
	public boolean includeFollowingNul = true;
	/** Use LOAD / direct global reads (inline memcpy of literals) as weak length evidence. */
	public boolean useLoadEvidence = true;
	/**
	 * Decompile with "respect read-only" off so loads from .rdata stay as loads instead of being
	 * folded into constants (required for inline-load evidence).
	 */
	public boolean ignoreReadOnly = true;
	/**
	 * Allow replacing existing string / char-array data that conflicts with a recovered string
	 * (e.g. an auto-created string that merged several non-terminated literals). Off by default:
	 * only undefined bytes are touched.
	 */
	public boolean replaceConflictingStrings = false;
	public int decompilerTimeoutSecs = 60;
	/** Report what would be created without changing the program. */
	public boolean previewOnly = false;

	public void registerOptions(Options opts) {
		opts.registerOption(OPT_MIN_LENGTH, minLength, null,
			"Minimum characters (excluding NUL) for a recovered string to be created.");
		opts.registerOption(OPT_MAX_LENGTH, maxLength, null,
			"Recovered lengths larger than this are ignored.");
		opts.registerOption(OPT_ALLOW_UTF8, allowUtf8, null,
			"Treat valid multi-byte UTF-8 sequences as printable characters.");
		opts.registerOption(OPT_INCLUDE_NUL, includeFollowingNul, null,
			"If the byte following the recovered length is 0, include it in the char array.");
		opts.registerOption(OPT_USE_LOADS, useLoadEvidence, null,
			"Use loads of referenced string bytes (inlined memcpy of a literal) as length " +
				"evidence. Weakest evidence; used only when no ptr/len pair is found.");
		opts.registerOption(OPT_IGNORE_READONLY, ignoreReadOnly, null,
			"Decompile with 'respect read-only memory' disabled so loads from read-only " +
				"memory are not folded to constants. Needed for inline-load evidence.");
		opts.registerOption(OPT_REPLACE_STRINGS, replaceConflictingStrings, null,
			"Replace existing string/char-array data that conflicts with a recovered string. " +
				"Other defined data and instructions are never replaced.");
		opts.registerOption(OPT_TIMEOUT, decompilerTimeoutSecs, null,
			"Per-function decompiler timeout in seconds.");
		opts.registerOption(OPT_PREVIEW, previewOnly, null,
			"Only report recovered strings; do not create any data.");
	}

	public void readOptions(Options opts) {
		minLength = Math.max(1, opts.getInt(OPT_MIN_LENGTH, minLength));
		maxLength = Math.max(minLength, opts.getInt(OPT_MAX_LENGTH, maxLength));
		allowUtf8 = opts.getBoolean(OPT_ALLOW_UTF8, allowUtf8);
		includeFollowingNul = opts.getBoolean(OPT_INCLUDE_NUL, includeFollowingNul);
		useLoadEvidence = opts.getBoolean(OPT_USE_LOADS, useLoadEvidence);
		ignoreReadOnly = opts.getBoolean(OPT_IGNORE_READONLY, ignoreReadOnly);
		replaceConflictingStrings = opts.getBoolean(OPT_REPLACE_STRINGS, replaceConflictingStrings);
		decompilerTimeoutSecs = Math.max(1, opts.getInt(OPT_TIMEOUT, decompilerTimeoutSecs));
		previewOnly = opts.getBoolean(OPT_PREVIEW, previewOnly);
	}

	/**
	 * Parse {@code key:value} (or {@code key=value}) pairs (used by the headless script).
	 * Use the colon form with analyzeHeadless.bat: cmd.exe splits arguments on '='.
	 * Unknown keys throw. Keys: min, max, utf8, nul, loads, ignoreReadOnly, replace, timeout,
	 * preview.
	 */
	public void parseArg(String arg) {
		int eq = arg.indexOf('=');
		if (eq < 0) {
			eq = arg.indexOf(':');
		}
		if (eq < 0) {
			throw new IllegalArgumentException("Expected key:value, got: " + arg);
		}
		String k = arg.substring(0, eq).trim();
		String v = arg.substring(eq + 1).trim();
		switch (k) {
			case "min" -> minLength = Math.max(1, Integer.parseInt(v));
			case "max" -> maxLength = Integer.parseInt(v);
			case "utf8" -> allowUtf8 = Boolean.parseBoolean(v);
			case "nul" -> includeFollowingNul = Boolean.parseBoolean(v);
			case "loads" -> useLoadEvidence = Boolean.parseBoolean(v);
			case "ignoreReadOnly" -> ignoreReadOnly = Boolean.parseBoolean(v);
			case "replace" -> replaceConflictingStrings = Boolean.parseBoolean(v);
			case "timeout" -> decompilerTimeoutSecs = Integer.parseInt(v);
			case "preview" -> previewOnly = Boolean.parseBoolean(v);
			default -> throw new IllegalArgumentException("Unknown option: " + k);
		}
	}
}

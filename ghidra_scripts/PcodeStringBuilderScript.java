// Recover string lengths from decompiler p-code and create char arrays at referenced string
// addresses that are not already defined. Same engine as the "Build Strings from P-code" plugin.
//
// Headless:
//   analyzeHeadless <projDir> <proj> -import <bin> -postScript PcodeStringBuilderScript.java [key:value ...]
// Options (key:value; key=value also works outside cmd.exe): min:2 max:4096 utf8:true nul:true loads:true ignoreReadOnly:true
//                      replace:false timeout:60 preview:false
// In the GUI it runs over the current selection's functions, or all functions if none.
//@category Strings
import java.util.ArrayList;
import java.util.List;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import stringbuilder.*;

public class PcodeStringBuilderScript extends GhidraScript {

	@Override
	protected void run() throws Exception {
		StringBuilderOptions opts = new StringBuilderOptions();
		for (String a : getScriptArgs()) {
			opts.parseArg(a);
		}

		List<Function> fns = new ArrayList<>();
		String scope;
		if (currentSelection != null && !currentSelection.isEmpty()) {
			currentProgram.getFunctionManager()
					.getFunctionsOverlapping(currentSelection)
					.forEachRemaining(fns::add);
			scope = "selection";
		}
		else {
			currentProgram.getFunctionManager().getFunctions(true).forEach(fns::add);
			scope = "all functions";
		}

		StringBuilderEngine.Result r = new StringBuilderEngine(currentProgram, opts).run(fns, monitor);
		println(StringBuilderPlugin.formatReport(r, scope));
	}
}

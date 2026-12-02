package stringbuilder;

import java.util.*;

import docking.action.builder.ActionBuilder;
import docking.options.OptionsService;
import ghidra.MiscellaneousPluginPackage;
import ghidra.app.context.ListingActionContext;
import ghidra.app.plugin.PluginCategoryNames;
import ghidra.app.plugin.ProgramPlugin;
import ghidra.app.services.ConsoleService;
import ghidra.framework.options.ToolOptions;
import ghidra.framework.plugintool.PluginInfo;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginStatus;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.listing.*;
import ghidra.util.Msg;
import ghidra.util.Swing;
import ghidra.util.task.*;

/**
 * Adds "Analysis &rarr; Build Strings from P-code" actions. For every string pointer a function
 * references, the length the code actually uses is recovered from decompiler p-code and a
 * {@code char[len]} array is created there if the bytes are still undefined.
 */
//@formatter:off
@PluginInfo(
	status = PluginStatus.RELEASED,
	packageName = MiscellaneousPluginPackage.NAME,
	category = PluginCategoryNames.ANALYSIS,
	shortDescription = "Create char arrays for strings sized by p-code",
	description = "Finds string pointers referenced in functions, recovers each string's " +
		"length from decompiler p-code (ptr/len call arguments, {ptr,len} stores, register-pair " +
		"returns, inline loads) and creates a char array at the referenced address when it is " +
		"not already defined. Useful for Rust, Go and other binaries whose string literals are " +
		"not NUL-terminated."
)
//@formatter:on
public class StringBuilderPlugin extends ProgramPlugin {

	private static final String MENU_GROUP = "PcodeStrings";
	private static final String[] MENU = { "Analysis", "Build Strings from P-code" };

	public StringBuilderPlugin(PluginTool tool) {
		super(tool);
		createActions();
	}

	@Override
	protected void init() {
		super.init();
		ToolOptions opts = tool.getOptions(StringBuilderOptions.CATEGORY);
		new StringBuilderOptions().registerOptions(opts);
	}

	private void createActions() {
		new ActionBuilder("Build P-code Strings (All Functions)", getName())
				.menuPath(MENU[0], MENU[1], "All Functions")
				.menuGroup(MENU_GROUP)
				.description("Recover string lengths from p-code in every function")
				.enabledWhen(c -> currentProgram != null)
				.onAction(c -> runAll())
				.buildAndInstall(tool);

		new ActionBuilder("Build P-code Strings (Selection)", getName())
				.menuPath(MENU[0], MENU[1], "Current Function / Selection")
				.menuGroup(MENU_GROUP)
				.description("Recover string lengths from p-code in the selected functions, " +
					"or the function at the cursor")
				.enabledWhen(c -> currentProgram != null && currentLocation != null)
				.onAction(c -> runScoped(currentSelection, currentLocation == null ? null
						: currentLocation.getAddress()))
				.buildAndInstall(tool);

		new ActionBuilder("Build P-code Strings (Popup)", getName())
				.withContext(ListingActionContext.class)
				.popupMenuPath("Build Strings from P-code")
				.popupMenuGroup("ZZZ")
				.enabledWhen(c -> c.getProgram() != null)
				.onAction(c -> runScoped(c.getSelection(), c.getAddress()))
				.buildAndInstall(tool);

		new ActionBuilder("P-code String Builder Options", getName())
				.menuPath(MENU[0], MENU[1], "Options...")
				.menuGroup(MENU_GROUP)
				.onAction(c -> {
					OptionsService svc = tool.getService(OptionsService.class);
					if (svc != null) {
						svc.showOptionsDialog(StringBuilderOptions.CATEGORY, "");
					}
				})
				.buildAndInstall(tool);
	}

	private void runAll() {
		Program p = currentProgram;
		List<Function> fns = new ArrayList<>();
		p.getFunctionManager().getFunctions(true).forEach(fns::add);
		launch(p, fns, "all functions");
	}

	private void runScoped(AddressSetView selection, ghidra.program.model.address.Address addr) {
		Program p = currentProgram;
		if (p == null) {
			return;
		}
		List<Function> fns = new ArrayList<>();
		if (selection != null && !selection.isEmpty()) {
			p.getFunctionManager().getFunctionsOverlapping(selection).forEachRemaining(fns::add);
		}
		else if (addr != null) {
			Function f = p.getFunctionManager().getFunctionContaining(addr);
			if (f != null) {
				fns.add(f);
			}
		}
		if (fns.isEmpty()) {
			Msg.showWarn(this, tool.getActiveWindow(), "Build Strings from P-code",
				"No function at the cursor or in the selection.");
			return;
		}
		launch(p, fns, fns.size() == 1 ? fns.get(0).getName() : fns.size() + " functions");
	}

	private void launch(Program program, List<Function> fns, String scope) {
		StringBuilderOptions opts = new StringBuilderOptions();
		opts.readOptions(tool.getOptions(StringBuilderOptions.CATEGORY));

		Task task = new Task("Build Strings from P-code", true, true, false) {
			@Override
			public void run(TaskMonitor monitor) {
				try {
					StringBuilderEngine.Result r =
						new StringBuilderEngine(program, opts).run(fns, monitor);
					Swing.runLater(() -> report(r, scope));
				}
				catch (ghidra.util.exception.CancelledException e) {
					Msg.info(StringBuilderPlugin.this, "Build Strings from P-code cancelled");
				}
				catch (Exception e) {
					Msg.showError(StringBuilderPlugin.this, null, "Build Strings from P-code",
						"Failed: " + e.getMessage(), e);
				}
			}
		};
		new TaskLauncher(task, tool.getActiveWindow());
	}

	private void report(StringBuilderEngine.Result r, String scope) {
		String text = formatReport(r, scope);
		ConsoleService console = tool.getService(ConsoleService.class);
		if (console != null) {
			console.println(text);
		}
		else {
			Msg.info(this, text);
		}
		Msg.showInfo(this, tool.getActiveWindow(), "Build Strings from P-code",
			r.summary() + (console != null ? "\n\nDetails were written to the Console window." : ""));
	}

	/** Human-readable report; shared with the headless script. */
	public static String formatReport(StringBuilderEngine.Result r, String scope) {
		StringBuilder sb = new StringBuilder();
		sb.append("=== Build Strings from P-code (").append(scope).append(") ===\n");
		sb.append(r.summary()).append('\n');
		if (!r.created.isEmpty()) {
			sb.append(r.preview ? "-- would create:\n" : "-- created:\n");
			for (StringBuilderEngine.Created c : r.created) {
				sb.append(String.format("  %s  char[%d]  %-16s %s @ %s  \"%s\"%n", c.address(),
					c.length(), c.evidence().label, c.function(), c.opAddress(), c.text()));
			}
		}
		if (!r.alreadyDefined.isEmpty()) {
			sb.append("-- skipped, already defined:\n");
			for (StringBuilderEngine.Existing e : r.alreadyDefined) {
				sb.append(String.format("  %s  p-code len %d  %-16s existing: %s  (from %s)%n",
					e.address(), e.length(), e.evidence().label, e.existing(), e.function()));
			}
		}
		if (!r.errors.isEmpty()) {
			sb.append("-- errors:\n");
			for (String e : r.errors) {
				sb.append("  ").append(e).append('\n');
			}
		}
		return sb.toString();
	}
}

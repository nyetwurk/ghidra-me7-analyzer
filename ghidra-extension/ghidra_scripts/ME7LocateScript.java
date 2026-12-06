//Run an installed me7info on this program's flash and import the label TSV.
//me7info is ME7INFO, or me7info on PATH. Without it, the script says so and
//leaves the program unchanged. generate --labels is the locator; this script
//does not carry a second copy of the needles.
//@category ME7
//@menupath Tools.ME7.Locate Labels

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

import ghidra.app.script.GhidraScript;
import ghidra.program.model.mem.MemoryBlock;

public class ME7LocateScript extends GhidraScript {

	private static final long FLASH = 0x800000;

	@Override
	protected void run() throws Exception {
		File me7info = me7info();
		if (me7info == null) {
			String env = System.getenv("ME7INFO");
			String why = env != null && !env.isEmpty()
					? "ME7INFO is not executable (" + env + ")"
					: "me7info not found on PATH";
			println("ME7Locate: " + why + "; labels unchanged");
			return;
		}
		MemoryBlock flash = currentProgram.getMemory().getBlock(toAddr(FLASH));
		if (flash == null || flash.getSize() == 0) {
			printerr("ME7Locate: no flash block at 0x800000");
			return;
		}
		File dir = Files.createTempDirectory("me7locate").toFile();
		try {
			byte[] img = new byte[(int) flash.getSize()];
			flash.getBytes(flash.getStart(), img);
			File bin = new File(dir, "image.bin");
			File tsv = new File(dir, "labels.tsv");
			Files.write(bin.toPath(), img);
			ProcessBuilder pb = new ProcessBuilder(me7info.getPath(), "generate",
				"-o", new File(dir, "image.ecu").getPath(),
				"-x", new File(dir, "image.xdf").getPath(),
				"--labels", tsv.getPath(), bin.getPath());
			pb.redirectErrorStream(true);
			Process p = pb.start();
			byte[] out = p.getInputStream().readAllBytes();
			int code = p.waitFor();
			if (code != 0 || !tsv.isFile()) {
				printerr("ME7Locate: me7info generate exited " + code + "\n" +
					new String(out, StandardCharsets.UTF_8));
				return;
			}
			println("ME7Locate: " + me7info.getPath());
			runScript("ME7ImportLabelsScript.java", new String[] { tsv.getAbsolutePath() });
		}
		finally {
			File[] files = dir.listFiles();
			if (files != null) {
				for (File f : files) {
					f.delete();
				}
			}
			dir.delete();
		}
	}

	/** ME7INFO when it is executable, else me7info on PATH. */
	private static File me7info() {
		String env = System.getenv("ME7INFO");
		if (env != null && !env.isEmpty()) {
			File f = new File(env);
			return f.canExecute() ? f : null;
		}
		String path = System.getenv("PATH");
		if (path == null) {
			return null;
		}
		for (String dir : path.split(File.pathSeparator)) {
			for (String name : new String[] { "me7info", "me7info.exe" }) {
				File f = new File(dir, name);
				if (f.canExecute()) {
					return f;
				}
			}
		}
		return null;
	}
}

// Test double for the fixed subprocess contracts used by the Windows test suite.
using System;
using System.IO;
using System.Reflection;

class Fixture {
    static int Main(string[] args) {
        string file = Assembly.GetExecutingAssembly().Location;
        string dir = Path.GetDirectoryName(file);
        string tool = Path.GetFileNameWithoutExtension(file);
        string cmd = String.Join(" ", args);
        string flags = tool == "syft"
            ? "AUTO=" + Environment.GetEnvironmentVariable("SYFT_CHECK_FOR_APP_UPDATE")
            : "DBAUTO=" + Environment.GetEnvironmentVariable("GRYPE_DB_AUTO_UPDATE")
            + " AGE=" + Environment.GetEnvironmentVariable("GRYPE_DB_VALIDATE_AGE")
            + " UPD=" + Environment.GetEnvironmentVariable("GRYPE_CHECK_FOR_APP_UPDATE");
        if (tool == "syft" || tool == "grype")
            File.AppendAllText(Path.Combine(dir, "..", "calls.log"), tool + " " + cmd + " | " + flags + "\n");
        string data = "restore.json";
        bool meta = false;
        if (cmd.StartsWith("version ")) { data = tool + "_version.json"; meta = true; }
        else if (cmd.StartsWith("db status ")) { data = "db.json"; meta = true; }
        else if (tool == "grype") data = "grype.json";
        else if (tool == "syft") data = "syft_cyclonedx.json";
        int rc = int.Parse(File.ReadAllText(Path.ChangeExtension(file, ".rc")));
        if (!meta && rc != 0) { Console.Error.WriteLine("boom"); return rc; }
        using (Stream input = File.OpenRead(Path.Combine(dir, data)))
            input.CopyTo(Console.OpenStandardOutput());
        return 0;
    }
}

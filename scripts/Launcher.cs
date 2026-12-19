using System;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Diagnostics;
using System.Security.Cryptography;

[assembly: AssemblyTitle("ClueSlate")]
[assembly: AssemblyProduct("ClueSlate")]
[assembly: AssemblyDescription("ClueSlate digital forensics practice lab")]
[assembly: AssemblyVersion("0.8.0.7")]
[assembly: AssemblyFileVersion("0.8.0.7")]
[assembly: AssemblyInformationalVersion("0.8.0-beta.7")]

internal static class Launcher {
    private static void CheckOrExtract(string root, bool create) {
        using (var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip"))
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Read))
        using (var hash = SHA256.Create()) {
            foreach (var entry in archive.Entries) {
                string path = Path.GetFullPath(Path.Combine(root, entry.FullName));
                if (!path.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("Invalid package entry.");
                if (entry.Name.Length == 0) continue;
                using (var source = entry.Open()) {
                    if (create) {
                        Directory.CreateDirectory(Path.GetDirectoryName(path));
                        using (var output = new FileStream(path, FileMode.CreateNew, FileAccess.Write))
                            source.CopyTo(output);
                    } else {
                        using (var file = File.OpenRead(path)) {
                            if (file.Length != entry.Length ||
                                !String.Equals(Convert.ToBase64String(hash.ComputeHash(file)),
                                               Convert.ToBase64String(hash.ComputeHash(source))))
                                throw new InvalidDataException("Modified file: " + entry.FullName);
                        }
                    }
                }
            }
        }
    }

    private static int Main(string[] args) {
        bool check = args.Length == 1 && args[0] == "--check-only";
        if (args.Length > 0 && !check) return 2;
        try {
            string root = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "ClueSlate-0.8.0-beta7");
            if (!Directory.Exists(root)) {
                Console.WriteLine("ClueSlate will unpack beside this launcher and download about 93 MB on first setup.");
                string stage = root + "-" + Guid.NewGuid().ToString("N").Substring(0,8);
                CheckOrExtract(stage, true);
                Directory.Move(stage, root);
            }
            CheckOrExtract(root, false);
            if (Directory.Exists(Path.Combine(root, ".venv")))
                throw new InvalidDataException("Use a fresh folder without a development environment.");
            var start = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                "/d /c ClueSlate.bat" + (check ? " --check-only" : ""));
            start.WorkingDirectory = root;
            start.UseShellExecute = false;
            start.EnvironmentVariables["PATH"] = Environment.SystemDirectory + ";" +
                Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0");
            using (Process child = Process.Start(start)) {
                child.WaitForExit();
                return child.ExitCode;
            }
        } catch (Exception error) {
            Console.Error.WriteLine(error.Message);
            Console.Error.WriteLine("Keep your data. Try the original launcher in a new writable folder.");
            if (!check && !Console.IsInputRedirected) Console.ReadLine();
            return 1;
        }
    }
}

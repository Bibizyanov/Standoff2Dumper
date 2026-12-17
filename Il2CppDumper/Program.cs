using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Il2CppDumper
{
    class Program
    {
        private static Config config;

        [STAThread]
        static void Main(string[] args)
        {
            config = JsonSerializer.Deserialize<Config>(
                File.ReadAllText(
                    Path.Combine(
                        AppContext.BaseDirectory,
                        "config.json"
                    )
                )
            );

            var script = Path.Combine(AppContext.BaseDirectory, "protected_metadata.py");
            if (!File.Exists(script))
            {
                Console.Error.WriteLine($"Missing file: {script}");
                Environment.ExitCode = 1;
                return;
            }

            if (args.FirstOrDefault() == "--self-test")
            {
                try
                {
                    Environment.ExitCode = RunPython(script, args);
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine(ex.Message);
                    Environment.ExitCode = 1;
                }
                return;
            }

            bool apiOnly = args.Contains("--api-only");
            args = args.Where(arg => arg != "--api-only").ToArray();
            string binaryPath = null;

            string outputDir = Path.Combine(
                AppContext.BaseDirectory,
                "dump"
            );

            Directory.CreateDirectory(outputDir);

            outputDir = Path.GetFullPath(outputDir);

            if (!outputDir.EndsWith(Path.DirectorySeparatorChar))
                outputDir += Path.DirectorySeparatorChar;

            if (args.Length > 0 && File.Exists(args[0]))
            {
                binaryPath = args[0];
            }

            if (args.Length > 1)
            {
                outputDir = Path.GetFullPath(args[1]);

                Directory.CreateDirectory(outputDir);

                if (!outputDir.EndsWith(Path.DirectorySeparatorChar))
                    outputDir += Path.DirectorySeparatorChar;
            }

            if (binaryPath == null &&
                RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                var dialog = new OpenFileDialog
                {
                    Filter = "libunity.so|libunity.so|Binary|*.*"
                };

                if (dialog.ShowDialog())
                {
                    binaryPath = dialog.FileName;
                }
            }

            if (binaryPath == null)
            {
                Console.WriteLine(
                    "usage: Il2CppDumper [--api-only] <libunity.so> [output-directory]"
                );

                return;
            }

            try
            {
                var status = RunPython(script, "--api-only", binaryPath, "-o", outputDir);
                if (apiOnly)
                {
                    Environment.ExitCode = status;
                    return;
                }
                if (status != 0)
                    Console.Error.WriteLine("API extraction failed. Continuing metadata dump.");

                var rebuilt =
                    ProtectedMetadataRebuilder.Rebuild(
                        binaryPath,
                        outputDir,
                        config
                    );

                Init(
                    rebuilt.BinaryPath,
                    rebuilt.MetadataPath,
                    out var metadata,
                    out var il2Cpp
                );

                Dump(
                    metadata,
                    il2Cpp,
                    outputDir
                );
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"ERROR: {ex.Message}"
                );
                Environment.ExitCode = 1;
            }
        }

        private static int RunPython(string script, params string[] arguments)
        {
            var start = new ProcessStartInfo
            {
                FileName = string.IsNullOrWhiteSpace(config.PythonExecutable) ? "python" : config.PythonExecutable,
                UseShellExecute = false
            };
            start.ArgumentList.Add(script);
            foreach (var argument in arguments)
                start.ArgumentList.Add(argument);
            using var process = Process.Start(start) ?? throw new InvalidOperationException("Python failed to start");
            process.WaitForExit();
            return process.ExitCode;
        }

        private static void Init(
            string binaryPath,
            string metadataPath,
            out Metadata metadata,
            out Il2Cpp il2Cpp
        )
        {
            var metadataBytes =
                File.ReadAllBytes(metadataPath);

            metadata = new Metadata(
                new MemoryStream(metadataBytes)
            );

            var binaryBytes =
                File.ReadAllBytes(binaryPath);

            if (binaryBytes.Length < 5 ||
                BitConverter.ToUInt32(binaryBytes, 0) != 0x464C457F ||
                binaryBytes[4] != 2)
            {
                throw new NotSupportedException(
                    "ELF64 required"
                );
            }

            il2Cpp = new Elf64(
                new MemoryStream(binaryBytes)
            );

            il2Cpp.SetProperties(
                metadata.Version,
                metadata.metadataUsagesCount
            );

            Console.WriteLine("Searching rebuilt stock registrations...");
            var methodCount = metadata.methodDefs.Count(x => x.methodIndex >= 0);
            if (!il2Cpp.PlusSearch(methodCount, metadata.typeDefs.Length, metadata.imageDefs.Length))
            {
                throw new InvalidDataException("Stock CodeRegistration/MetadataRegistration not found in rebuilt libunity.so");
            }
        }

        private static void Dump(
            Metadata metadata,
            Il2Cpp il2Cpp,
            string outputDir
        )
        {
            Directory.CreateDirectory(outputDir);

            if (!outputDir.EndsWith(Path.DirectorySeparatorChar))
                outputDir += Path.DirectorySeparatorChar;

            var executor = new Il2CppExecutor(
                metadata,
                il2Cpp
            );

            var decompiler = new Il2CppDecompiler(
                executor
            );

            decompiler.Decompile(
                config,
                outputDir
            );

            if (config.DumpTypeDefIndex)
            {
                var emittedTypes = File.ReadLines(Path.Combine(outputDir, "dump.cs"))
                    .Count(line => line.Contains("// TypeDefIndex: "));
                if (emittedTypes != metadata.typeDefs.Length)
                {
                    throw new InvalidDataException(
                        $"Incomplete dump.cs: {emittedTypes}/{metadata.typeDefs.Length} types. " +
                        "An image was skipped after an exception. Inspect the exception in dump.cs."
                    );
                }
            }

            if (config.GenerateStruct)
            {
                var structGenerator =
                    new StructGenerator(
                        executor
                    );

                structGenerator.WriteScript(
                    outputDir
                );
            }

            if (config.GenerateDummyDll)
            {
                DummyAssemblyExporter.Export(
                    executor,
                    outputDir,
                    config.DummyDllAddToken
                );
            }

            Console.WriteLine("Done");
        }
    }
}
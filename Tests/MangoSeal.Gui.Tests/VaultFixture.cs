/*
 * MangoSeal
 * Copyright (C) 2025-2026 Luke Tomasello <luke@tomasello.com>
 *
 * This file is part of MangoSeal.
 *
 * MangoSeal is free software: you can redistribute it and/or modify it under
 * the terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of the License, or (at your option) any later
 * version.
 *
 * MangoSeal is distributed in the hope that it will be useful, but WITHOUT ANY
 * WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR
 * A PARTICULAR PURPOSE. See the GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License along with
 * MangoSeal. If not, see <https://www.gnu.org/licenses/>.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

using System.Diagnostics;
using System.Globalization;
using MangoSeal.Core;
using MangoSeal.Gui.ViewModels;

namespace MangoSeal.Gui.Tests;

internal sealed class VaultFixture : IDisposable
{
    private readonly CultureInfo _previousCulture = CultureInfo.CurrentCulture;

    public VaultFixture()
    {
        Root = Directory.CreateTempSubdirectory("MangoSeal-gui-tests-").FullName;
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("en-US");
    }

    public string Root { get; }
    public string Password { get; } = Guid.NewGuid().ToString("N");

    public string InFixture(string path)
    {
        string fullPath = Path.GetFullPath(Path.Combine(Root, path));
        string relative = Path.GetRelativePath(Root, fullPath);
        if (Path.IsPathRooted(relative) || relative == ".." ||
            relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("A test path escaped its disposable fixture.");
        }
        return fullPath;
    }

    public string Seal(string name, bool empty = false, string? password = null, bool legacy = false)
    {
        string path = InFixture(name);
        Directory.CreateDirectory(path);
        if (!empty)
        {
            Directory.CreateDirectory(Path.Combine(path, "Documents", "Sub"));
            Directory.CreateDirectory(Path.Combine(path, "Documents", "Empty"));
            File.WriteAllText(Path.Combine(path, "root.txt"), new string('r', 1600));
            File.WriteAllText(Path.Combine(path, "Documents", "a.txt"), "original file A");
            File.WriteAllText(Path.Combine(path, "Documents", "b.txt"), new string('b', 2250));
            File.WriteAllText(Path.Combine(path, "Documents", "Sub", "f.txt"), new string('n', 4096));
        }

        // Seal is still a CLI operation. Use its real Core-backed path, as CoreTests does.
        var start = new ProcessStartInfo("dotnet")
        {
            UseShellExecute = false,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
            WorkingDirectory = Root,
        };
        foreach (string arg in new[]
        {
            Path.Combine(AppContext.BaseDirectory, "mangoseal.dll"), "seal", path,
            "--kdf-mem=8", "--kdf-time=1", "--kdf-lanes=1", legacy ? "--format=1" : "--format=2"
        })
        {
            start.ArgumentList.Add(arg);
        }
        using var process = Process.Start(start) ?? throw new InvalidOperationException("Fixture sealer did not start.");
        var output = process.StandardOutput.ReadToEndAsync();
        var errors = process.StandardError.ReadToEndAsync();
        process.StandardInput.WriteLine(password ?? Password);
        process.StandardInput.Close();
        if (!process.WaitForExit(30_000))
        {
            process.Kill();
            process.WaitForExit();
            throw new TimeoutException("The disposable vault did not seal.");
        }
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Fixture seal failed ({process.ExitCode}).\n{output.GetAwaiter().GetResult()}\n{errors.GetAwaiter().GetResult()}");
        return path;
    }

    public VaultSession Open(string path, string? password = null) =>
        VaultSession.Open(InFixture(path), password ?? Password);

    public string SealWithDamagedBranch(string name)
    {
        string path = Seal(name);
        string catalog;
        using (var session = Open(path))
        {
            var docs = session.Root.Children.Single(node => node.Name == "Documents");
            var subfolder = docs.Children.Single(node => node.Name == "Sub");
            catalog = Path.Combine(path, subfolder.RelTokenPath.Replace('/', Path.DirectorySeparatorChar), ".mango.map");
        }
        File.Delete(InFixture(catalog));
        return path;
    }

    public string SealedPath(VaultNode node) =>
        InFixture(Path.Combine(node.SealedRoot, node.RelTokenPath.Replace('/', Path.DirectorySeparatorChar)));

    public void Dispose()
    {
        try
        {
            var root = new DirectoryInfo(Root);
            string temp = Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
            var comparison = OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
            if (!string.Equals(root.Parent?.FullName, temp, comparison) ||
                !root.Name.StartsWith("MangoSeal-gui-tests-", StringComparison.Ordinal) ||
                (root.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("Refusing to remove an unexpected test directory.");
            }
            root.Delete(recursive: true);
        }
        finally
        {
            CultureInfo.CurrentCulture = _previousCulture;
        }
    }
}

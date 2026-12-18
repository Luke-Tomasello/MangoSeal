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

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;

// Serializes cooperating writers for the same vault path. A process exit releases the
// mutex, so a failed operation leaves only the regular transaction artifacts to inspect.
internal sealed class VaultMutationLock : IDisposable
{
    private readonly Mutex _mutex;

    private VaultMutationLock(Mutex mutex) => _mutex = mutex;

    public static VaultMutationLock? TryAcquire(string path)
    {
        // Treat case variants as one path. This also covers case-insensitive mounts.
        string root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path)).ToUpperInvariant();
        string id = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(root)));
        var mutex = new Mutex(false, "MangoSeal.Vault." + id);
        try
        {
            if (mutex.WaitOne(0))
                return new VaultMutationLock(mutex);
        }
        catch (AbandonedMutexException)
        {
            // WaitOne granted the mutex. The normal transaction checks handle existing artifacts.
            return new VaultMutationLock(mutex);
        }
        catch
        {
            mutex.Dispose();
            throw;
        }
        mutex.Dispose();
        return null;
    }

    public void Dispose()
    {
        _mutex.ReleaseMutex();
        _mutex.Dispose();
    }
}

internal static class LockChecker
{
    // Check for Windows file locks without renaming the live directory during preflight.
    public static bool CheckLocks(string rootPath, string dbPath, TextWriter output, TextWriter errors)
    {
        // Restart Manager is Windows-only. The transaction's directory moves handle commit
        // failures on every platform.
        if (!OperatingSystem.IsWindows())
            return true;

        // Normalize to full paths
        string root = Path.GetFullPath(rootPath);
        string db = Path.GetFullPath(dbPath);

        int handle = 0;
        string key = Guid.NewGuid().ToString("N");

        int rc = RmStartSession(out handle, 0, key);
        if (rc != 0)
        {
            // Per your preference: fail-quiet if RM is unavailable
            output.WriteLine($"Debug: RmStartSession rc={rc} (Restart Manager unavailable). Skipping lock check.");
            return true;
        }

        try
        {
            // Register the root directory (this is the thing we will rename/mutate)
            // You can include mango.db as well; it doesn't hurt.
            string[] files = new[] { root, db };
            rc = RmRegisterResources(handle, (uint)files.Length, files, 0, null, 0, null);
            if (rc != 0)
            {
                output.WriteLine($"Debug: RmRegisterResources rc={rc} (continuing without lock list).");
                return true; // don’t block the run if registration failed
            }

            // Probe for locking processes
            uint procInfoNeeded = 0, procInfo = 0, rebootReasons = 0;
            rc = RmGetList(handle, out procInfoNeeded, ref procInfo, null, ref rebootReasons);
            if (rc == ERROR_MORE_DATA)
            {
                // Allocate and call again
                var arr = new RM_PROCESS_INFO[procInfoNeeded];
                procInfo = procInfoNeeded;
                rc = RmGetList(handle, out procInfoNeeded, ref procInfo, arr, ref rebootReasons);
                if (rc == 0 && procInfo > 0)
                {
                    // Report just the first offender (as requested)
                    var p = arr[0];
                    string name = p.strAppName;
                    int pid = (int)p.Process.dwProcessId;

                    errors.WriteLine(
                        "[ERROR] Another process is holding this tree.\n" +
                        $"  Offender: {name} (PID {pid})\n" +
                        $"  Example path in use: {root}\n" +
                        "  Close that app/window (e.g., a Console at this directory, Explorer, an editor) and try again.");

                    return false; // bail
                }
            }
            // No lockers found (or RM couldn’t enumerate any)
            return true;
        }
        finally
        {
            RmEndSession(handle);
        }
    }

    // ---- P/Invoke --------------------------------------------------------------
    private const int ERROR_MORE_DATA = 234;

    [StructLayout(LayoutKind.Sequential)]
    private struct RM_UNIQUE_PROCESS
    {
        public int dwProcessId;
        public System.Runtime.InteropServices.ComTypes.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
        public string strServiceShortName;

        public uint ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [SupportedOSPlatform("windows")]
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out int pSessionHandle, int dwSessionFlags, string strSessionKey);

    [SupportedOSPlatform("windows")]
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        int pSessionHandle,
        uint nFiles,
        string[] rgsFilenames,
        uint nApplications,
        RM_UNIQUE_PROCESS[] rgApplications,
        uint nServices,
        string[] rgsServiceNames);

    [SupportedOSPlatform("windows")]
    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmGetList(
        int dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        [In, Out] RM_PROCESS_INFO[] rgAffectedApps,
        ref uint lpdwRebootReasons);

    [SupportedOSPlatform("windows")]
    [DllImport("rstrtmgr.dll")]
    private static extern int RmEndSession(int pSessionHandle);

}

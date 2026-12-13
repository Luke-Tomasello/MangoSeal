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
using System.Text;

internal static class LockChecker
{
    public static bool TryProbeRename(DirectoryInfo dir, out string error)
    {
        error = "";

        // skip the root of the tree (caller's decision)
        var parent = dir.Parent;
        if (parent == null) return true;

        string original = dir.FullName;

        // Use Path.GetRandomFileName() for the probe name (kept in same parent directory)
        string tempName = Path.GetRandomFileName();   // safe, unique
        string tempPath = Path.Combine(parent.FullName, tempName);

        try
        {
            // Attempt rename → this fails with sharing violation if ANY process is inside dir
            Directory.Move(original, tempPath);
        }
        catch (Exception ex)
        {
            error = $"Cannot rename directory:\n  {dir.FullName}\nReason: {ex.Message}";
            return false;
        }

        // Rename back
        try
        {
            Directory.Move(tempPath, original);
        }
        catch (Exception ex)
        {
            // Extremely unlikely unless something jumped in between (AV scanner etc.)
            error = $"Rename-back failure:\n  temp:{tempPath}\n  orig:{original}\nReason: {ex.Message}";
            return false;
        }

        return true;
    }

    // --- Restart Manager preflight (Windows only) -------------------------------
    public static bool CheckLocks(string rootPath, string dbPath)
    {
        // Restart Manager is Windows-only. On Linux/macOS, skip it: Unix advisory-locking
        // semantics let the rename-based commit proceed even with files open, so the failure
        // mode this guards against does not arise there, and the portable TryProbeRename()
        // preflight has already run.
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
            Console.WriteLine($"Debug: RmStartSession rc={rc} (Restart Manager unavailable). Skipping lock check.");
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
                Console.WriteLine($"Debug: RmRegisterResources rc={rc} (continuing without lock list).");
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

                    Console.Error.WriteLine(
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

# MangoSeal GUI tests

Run these tests from a scratch copy of the MangoSeal tree if the desktop app or CLI is open in your working copy. Build with the .NET 8 SDK or newer.

## View model, Core and headless GUI

```powershell
dotnet run --project Tests/MangoSeal.Gui.Tests -c Release
```

The plain xUnit cases cover the view model, selection scoping and extraction plans. The Avalonia.Headless cases load the real windows and XAML, exercise mouse and keyboard input, and verify unlock, integrity checks, export, and vault password operations. Password tests cover selection, fast changes, rotation, the v1 upgrade prompt, and session reopening. In-place seal and unseal tests exercise the folder picker, explicit vault selection, whole-batch preflight, and the browser after success or failure.

The harness uses the built CLI to seal disposable fixtures. The desktop and CLI use the same Core conversion workflow. It opens them through Core with generated passwords and removes the fixtures after each case. The headless picker supplies folder selections to the real window handlers through Avalonia's storage provider factory. The test project opts into this Avalonia API and pins its headless package to the desktop version. Update those versions together.

Run the same project on Linux x64. Headless rendering uses Skia and needs the host's usual fontconfig library and fonts. A desktop session is unnecessary for these cases.

## Light and dark screenshots

Set `MANGOSEAL_GUI_SCREENSHOTS` to a fresh directory before running the suite. It saves PNGs of the browser and the dialogs covered by the screenshot test in both themes.

```powershell
$env:MANGOSEAL_GUI_SCREENSHOTS = Join-Path ([IO.Path]::GetTempPath()) ("MangoSeal-Gui-" + [guid]::NewGuid())
dotnet run --project Tests/MangoSeal.Gui.Tests -c Release
Remove-Item Env:MANGOSEAL_GUI_SCREENSHOTS
```

With the variable unset, the tests render into disposable fixture directories. Keep screenshots and other test output outside SVN.

## Native Windows smoke

Use an interactive Windows desktop and Windows PowerShell in STA mode. The smoke opens a scratch instance and needs focus briefly for password entry and the tree context menu. It checks the GUI subsystem and icons, selects a disposable vault through the Windows folder picker, unlocks it, then exports through the native destination picker. The test chooses Skip in the real collision dialog and verifies the destination file survives unchanged. It also launches the desktop executable with vault paths and globs to check matching, deduplication, the password prompt, automatic unlock, and retry.

Build the test project in the scratch copy to produce the app and CLI used by the smoke.

```powershell
dotnet build Tests/MangoSeal.Gui.Tests -c Release
powershell.exe -NoProfile -STA -File Tests/MangoSeal.Gui.Tests/Invoke-NativeSmoke.ps1 `
  -GuiExe MangoSeal.Gui/bin/Release/net8.0/MangoSeal.Gui.exe `
  -CliDll bin/Release/net8.0/mangoseal.dll
```

Use [the release smoke](../Invoke-ReleaseSmoke.ps1) to run this test against
the extracted desktop and CLI release archives. It supplies the packaged CLI
executable with `-CliExe`.

The native picker checks use the English Windows dialog labels. The script tracks and closes the processes it starts and removes its disposable vaults and destination.

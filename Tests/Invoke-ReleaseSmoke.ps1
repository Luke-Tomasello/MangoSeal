# Copyright (C) 2026 Luke Tomasello
# SPDX-License-Identifier: GPL-3.0-or-later

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $PackageDirectory,

    [Parameter(Mandatory = $true)]
    [ValidateSet('win-x64', 'linux-x64', 'osx-x64', 'osx-arm64')]
    [string] $Rid
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$runtime = [Runtime.InteropServices.RuntimeInformation]
$platform = [Runtime.InteropServices.OSPlatform]
$os = if ($runtime::IsOSPlatform($platform::Windows)) { 'win' }
      elseif ($runtime::IsOSPlatform($platform::Linux)) { 'linux' }
      elseif ($runtime::IsOSPlatform($platform::OSX)) { 'osx' }
      else { throw 'Unsupported test host.' }
$hostRid = "$os-$($runtime::OSArchitecture.ToString().ToLowerInvariant())"
# Apple silicon can also run the Intel package when Rosetta is installed.
if ($Rid -ne $hostRid -and !($Rid -eq 'osx-x64' -and $hostRid -eq 'osx-arm64')) {
    throw "Run the $Rid check on a matching host. This host is $hostRid."
}

$packageRoot = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$release = [IO.File]::ReadAllText((Join-Path $packageRoot 'release.json')) | ConvertFrom-Json
$cliZip = Join-Path $packageRoot "MangoSeal-$Rid.zip"
$desktopZip = Join-Path $packageRoot "MangoSeal-Desktop-$Rid.zip"
$resultPath = Join-Path $packageRoot "$Rid.smoke.json"
$hashes = [ordered]@{
    Revision = $release.Revision
    Rid = $Rid
    CLI = (Get-FileHash -LiteralPath $cliZip -Algorithm SHA256).Hash
    Desktop = (Get-FileHash -LiteralPath $desktopZip -Algorithm SHA256).Hash
}
if (Test-Path -LiteralPath $resultPath) { Remove-Item -LiteralPath $resultPath }

$tempRoot = (Get-Item -LiteralPath ([IO.Path]::GetTempPath())).FullName
$name = 'mangoseal-smoke-' + [Guid]::NewGuid().ToString('N')
$scratch = Join-Path $tempRoot $name
$app = $null
try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    $cliFolder = Join-Path $scratch 'cli'
    $guiFolder = Join-Path $scratch 'desktop'
    Expand-Archive -LiteralPath $cliZip -DestinationPath $cliFolder
    Expand-Archive -LiteralPath $desktopZip -DestinationPath $guiFolder
    $cli = Join-Path $cliFolder $(if ($os -eq 'win') { 'mangoseal.exe' } else { 'mangoseal' })
    $guiRelative = switch ($os) {
        'win' { 'MangoSeal.Gui.exe' }
        'linux' { 'MangoSeal.Gui' }
        'osx' { 'MangoSeal.app/Contents/MacOS/MangoSeal.Gui' }
    }
    $gui = Join-Path $guiFolder $guiRelative

    if ($os -ne 'win') {
        # Expand-Archive can normalize Unix modes depending on the PowerShell version.
        & chmod +x $cli $gui
        if ($LASTEXITCODE -ne 0) { throw 'The archives are missing their executables.' }
    }
    if ($os -eq 'osx') {
        & /usr/bin/plutil -lint (Join-Path $guiFolder 'MangoSeal.app/Contents/Info.plist')
        if ($LASTEXITCODE -ne 0) { throw 'The desktop bundle has invalid metadata.' }
        foreach ($binary in $cli, $gui) {
            & /usr/bin/codesign --verify --strict $binary
            if ($LASTEXITCODE -ne 0) { throw "Invalid macOS signature on $binary." }
        }
    }

    $version = & $cli version
    if ($LASTEXITCODE -ne 0 -or ($version -join ' ') -notmatch "\b$([regex]::Escape($release.Version))\b") {
        throw "The CLI did not report MangoSeal $($release.Version)."
    }

    $vault = Join-Path $scratch 'ReleaseSmokeVault'
    [void][IO.Directory]::CreateDirectory($vault)
    $file = Join-Path $vault 'ReleaseSmoke.txt'
    [IO.File]::WriteAllText($file, 'MangoSeal release smoke fixture')
    $before = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $password = [Guid]::NewGuid().ToString('N')
    & $cli seal $vault "--password=$password" --kdf-mem=8 --kdf-time=1 --kdf-lanes=1
    if ($LASTEXITCODE -ne 0) { throw 'The CLI could not seal the fixture.' }
    & $cli test $vault "--password=$password"
    if ($LASTEXITCODE -ne 0) { throw 'The CLI integrity check failed.' }

    if ($os -eq 'win') {
        $nativeSmoke = Join-Path $PSScriptRoot 'MangoSeal.Gui.Tests/Invoke-NativeSmoke.ps1'
        & powershell.exe -NoProfile -STA -File $nativeSmoke -GuiExe $gui -CliExe $cli
        if ($LASTEXITCODE -ne 0) { throw 'The Windows desktop smoke failed.' }
    }
    else {
        # Check the real Linux/macOS desktop backend as well as the CLI. Observe the
        # package's open vault to catch startup failures that leave a process running.
        $start = [Diagnostics.ProcessStartInfo]::new($gui)
        $start.UseShellExecute = $false
        $start.WorkingDirectory = $scratch
        $start.ArgumentList.Add($vault)
        $start.ArgumentList.Add("--password=$password")
        $app = [Diagnostics.Process]::Start($start)
        if ($app.WaitForExit(3000)) { throw "The desktop app exited during startup ($($app.ExitCode))." }
        Write-Host 'Confirm MangoSeal displays ReleaseSmokeVault with ReleaseSmoke.txt, then close the app.'
        if ((Read-Host 'Did the vault open correctly? [y/N]') -notin @('y', 'yes')) {
            throw 'The desktop run was not confirmed.'
        }
        if (!$app.WaitForExit(10000) -or $app.ExitCode -ne 0) {
            throw 'The desktop app did not exit cleanly.'
        }
    }

    & $cli unseal $vault "--password=$password"
    if ($LASTEXITCODE -ne 0 -or (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $before) {
        throw 'The CLI round-trip changed the fixture.'
    }
    [IO.File]::WriteAllText($resultPath, ($hashes | ConvertTo-Json))
    Write-Host "$Rid release check passed for $($release.Version)."
}
finally {
    if ($null -ne $app) {
        if (!$app.HasExited) { $app.Kill(); $app.WaitForExit() }
        $app.Dispose()
    }
    if (Test-Path -LiteralPath $scratch) {
        $created = Get-Item -LiteralPath $scratch -Force
        if ($created.Parent.FullName.TrimEnd([IO.Path]::DirectorySeparatorChar) -ne
            $tempRoot.TrimEnd([IO.Path]::DirectorySeparatorChar) -or $created.Name -ne $name -or
            ($created.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Refusing to remove an unexpected smoke directory: $scratch"
        }
        Remove-Item -LiteralPath $created.FullName -Recurse -Force
    }
}

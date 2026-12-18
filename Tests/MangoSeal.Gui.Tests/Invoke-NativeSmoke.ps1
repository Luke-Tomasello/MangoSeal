# MangoSeal Windows desktop smoke test
# Copyright (C) 2026 Luke Tomasello
# SPDX-License-Identifier: GPL-3.0-or-later

[CmdletBinding(DefaultParameterSetName = 'FrameworkDependent')]
param(
    [Parameter(Mandatory = $true)]
    [string] $GuiExe,

    [Parameter(Mandatory = $true, ParameterSetName = 'FrameworkDependent')]
    [string] $CliDll,

    [Parameter(Mandatory = $true, ParameterSetName = 'SelfContained')]
    [string] $CliExe,

    [ValidateRange(5, 120)]
    [int] $TimeoutSeconds = 20
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::UserInteractive -or
    [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
    throw 'Use Windows PowerShell -STA on an interactive Windows desktop.'
}

$GuiExe = (Resolve-Path -LiteralPath $GuiExe).Path
$cli = 'dotnet'
$cliArgs = @()
if ($CliExe) {
    $cli = (Resolve-Path -LiteralPath $CliExe).Path
}
else {
    $cliArgs = @((Resolve-Path -LiteralPath $CliDll).Path)
}
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes, System.Windows.Forms
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class MangoSealSmokeWin32
{
    [DllImport("shell32.dll", CharSet = CharSet.Unicode)]
    public static extern uint ExtractIconEx(string file, int index, IntPtr large, IntPtr small, uint count);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    public static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint msg, UIntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out UIntPtr result);
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", CharSet = CharSet.Unicode)]
    public static extern IntPtr SetControlText(IntPtr hwnd, uint msg, UIntPtr wParam,
        string text, uint flags, uint timeout, out UIntPtr result);
    [DllImport("user32.dll")]
    public static extern bool PostMessage(IntPtr hwnd, uint msg, UIntPtr wParam, IntPtr lParam);
    [DllImport("user32.dll")]
    public static extern bool SetForegroundWindow(IntPtr hwnd);
    [DllImport("user32.dll")]
    public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")]
    public static extern uint GetWindowThreadProcessId(IntPtr hwnd, out uint processId);
}
'@

$desktop = [System.Windows.Automation.AutomationElement]::RootElement
$children = [System.Windows.Automation.TreeScope]::Children
$descendants = [System.Windows.Automation.TreeScope]::Descendants
$nameProperty = [System.Windows.Automation.AutomationElement]::NameProperty
$processProperty = [System.Windows.Automation.AutomationElement]::ProcessIdProperty
$idProperty = [System.Windows.Automation.AutomationElement]::AutomationIdProperty
$invokePattern = [System.Windows.Automation.InvokePattern]::Pattern
$valuePattern = [System.Windows.Automation.ValuePattern]::Pattern

function Wait-Ui([string] $description, [scriptblock] $probe) {
    $until = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
    do {
        try {
            $found = & $probe
            if ($found) { return $found }
        } catch [System.Windows.Automation.ElementNotAvailableException] {
            # A popup was replaced during the query; retry on the current automation tree.
        }
        Start-Sleep -Milliseconds 100
    } while ([DateTime]::UtcNow -lt $until)
    throw "Timed out waiting for $description."
}

function Find-Name($parent, [string] $name) {
    $condition = [System.Windows.Automation.PropertyCondition]::new($nameProperty, $name)
    $parent.FindFirst($descendants, $condition)
}

function Find-Id($parent, [string] $id) {
    $condition = [System.Windows.Automation.PropertyCondition]::new($idProperty, $id)
    $parent.FindFirst($descendants, $condition)
}

function Find-AppWindow([string] $name) {
    $condition = [System.Windows.Automation.PropertyCondition]::new($nameProperty, $name)
    $windowType = [System.Windows.Automation.PropertyCondition]::new(
        [System.Windows.Automation.AutomationElement]::ControlTypeProperty,
        [System.Windows.Automation.ControlType]::Window)
    $titleAndType = [System.Windows.Automation.AndCondition]::new($condition, $windowType)
    $both = [System.Windows.Automation.AndCondition]::new($titleAndType, $byProcess)
    $window = $desktop.FindFirst($children, $both)
    if ($window) { return $window }
    foreach ($parent in $desktop.FindAll($children, $byProcess)) {
        $window = $parent.FindFirst($descendants, $both)
        if ($window) { return $window }
    }
}

function Invoke-Control($control) {
    $control.GetCurrentPattern($invokePattern).Invoke()
}

function Confirm-AppHandle([IntPtr] $handle) {
    [uint32] $owner = 0
    [void][MangoSealSmokeWin32]::GetWindowThreadProcessId($handle, [ref]$owner)
    if ($owner -ne $gui.Id) {
        throw 'The control window does not belong to the scratch MangoSeal process.'
    }
}

function Choose-Folder([string] $title, [string] $path) {
    # The shell opens its picker as a child window of MangoSeal in the automation tree.
    $picker = Wait-Ui 'the native folder picker' { Find-Name $main $title }
    $nameField = Wait-Ui 'the folder-name field' { Find-Id $picker '1152' }
    $select = Wait-Ui 'Select Folder' { Find-Name $picker 'Select Folder' }

    # Shell controls can be exposed as Win32 panes when UIA's Value/Invoke patterns are unavailable.
    $pattern = $null
    if ($nameField.TryGetCurrentPattern($valuePattern, [ref]$pattern)) {
        $pattern.SetValue($path)
    } else {
        $handle = [IntPtr]$nameField.Current.NativeWindowHandle
        Confirm-AppHandle $handle
        [UIntPtr] $result = [UIntPtr]::Zero
        $sent = [MangoSealSmokeWin32]::SetControlText(
            $handle, 0xC, [UIntPtr]::Zero, $path, 2, 2000, [ref]$result)
        if ($sent -eq [IntPtr]::Zero -or $result -eq [UIntPtr]::Zero) { throw 'Could not set the folder name.' }
    }
    $pattern = $null
    if ($select.TryGetCurrentPattern($invokePattern, [ref]$pattern)) {
        $pattern.Invoke()
    } else {
        $handle = [IntPtr]$select.Current.NativeWindowHandle
        Confirm-AppHandle $handle
        if (-not [MangoSealSmokeWin32]::PostMessage($handle, 0xF5, [UIntPtr]::Zero, [IntPtr]::Zero)) {
            throw 'Could not click Select Folder.'
        }
    }
}

function Send-AppKeys($control, $owner, [string] $keys) {
    [void][MangoSealSmokeWin32]::SetForegroundWindow([IntPtr]$owner.Current.NativeWindowHandle)
    $control.SetFocus()
    Confirm-AppHandle ([MangoSealSmokeWin32]::GetForegroundWindow())
    if (-not $control.Current.HasKeyboardFocus) {
        throw 'The scratch MangoSeal control did not receive keyboard focus.'
    }
    [System.Windows.Forms.SendKeys]::SendWait($keys)
}

function Close-SmokeApp([System.Diagnostics.Process] $process) {
    if ($null -eq $process) { return }
    try {
        if (-not $process.HasExited) {
            [void]$process.CloseMainWindow()
            if (-not $process.WaitForExit(3000)) {
                $process.Kill()
                [void]$process.WaitForExit(3000)
            }
        }
    } finally {
        $process.Dispose()
    }
}

$reader = [IO.BinaryReader]::new([IO.File]::OpenRead($GuiExe))
try {
    $reader.BaseStream.Position = 0x3c
    $reader.BaseStream.Position = $reader.ReadInt32()
    if ($reader.ReadUInt32() -ne 0x4550) { throw 'Expected a Windows executable.' }
    $reader.BaseStream.Position += 20 + 68
    if ($reader.ReadUInt16() -ne 2) { throw 'Expected the Windows GUI subsystem.' }
} finally {
    $reader.Dispose()
}
if ([MangoSealSmokeWin32]::ExtractIconEx($GuiExe, -1, [IntPtr]::Zero, [IntPtr]::Zero, 0) -eq 0) {
    throw 'The executable has no embedded Windows icon.'
}
Write-Host 'PASS Windows GUI subsystem and executable icon'

$tempParent = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd('\')
$fixtureName = 'MangoSeal-native-smoke-' + [Guid]::NewGuid().ToString('N')
$fixture = Join-Path $tempParent $fixtureName
$gui = $null
try {
    [void][IO.Directory]::CreateDirectory($fixture)
    $vault = Join-Path $fixture 'NativeVault'
    $dest = Join-Path $fixture 'Exported'
    $collision = Join-Path $dest 'NativeVault\Note.txt'
    [void][IO.Directory]::CreateDirectory($vault)
    [void][IO.Directory]::CreateDirectory((Split-Path -Parent $collision))
    [IO.File]::WriteAllText((Join-Path $vault 'Note.txt'), 'original fixture')
    [IO.File]::WriteAllText($collision, 'existing fixture')
    $password = 'fixture ' + [Guid]::NewGuid().ToString('N')
    $password | & $cli @cliArgs seal $vault --kdf-mem=8 --kdf-time=1 --kdf-lanes=1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not seal the disposable native smoke vault.' }

    $gui = Start-Process -FilePath $GuiExe -WorkingDirectory $fixture -PassThru
    $byProcess = [System.Windows.Automation.PropertyCondition]::new($processProperty, $gui.Id)
    $main = Wait-Ui 'the MangoSeal window' { Find-AppWindow 'MangoSeal' }
    [UIntPtr] $icon = [UIntPtr]::Zero
    $reply = [MangoSealSmokeWin32]::SendMessageTimeout(
        [IntPtr]$main.Current.NativeWindowHandle, 0x7f, [UIntPtr]::new([uint32]1), [IntPtr]::Zero, 2, 1500, [ref]$icon)
    if ($reply -eq [IntPtr]::Zero -or $icon -eq [UIntPtr]::Zero) {
        throw 'The MangoSeal window did not return its application icon.'
    }
    Write-Host 'PASS Application window icon'

    $ellipsis = [char]0x2026
    Invoke-Control (Wait-Ui 'Open toolbar button' { Find-Id $main 'OpenTool' })
    Choose-Folder 'Choose one or more sealed MangoSeal folders' $vault
    [void](Wait-Ui 'the picker to close after selecting the vault' {
        -not (Find-Name $main 'Choose one or more sealed MangoSeal folders')
    })
    $unlock = Wait-Ui 'the unlock dialog' { Find-AppWindow 'Unlock vaults' }
    $edit = Wait-Ui 'the password field' { Find-Id $unlock 'PasswordInput' }
    Send-AppKeys $edit $unlock $password
    Invoke-Control (Wait-Ui 'Unlock' { Find-Name $unlock 'Unlock' })
    $vaultLabel = Wait-Ui 'the unlocked vault row' { Find-Name $main 'NativeVault/' }
    [void](Wait-Ui 'the opened vault in the title bar' { Find-AppWindow ("NativeVault " + [char]0x2014 + " MangoSeal") })
    Write-Host 'PASS Native folder picker and vault unlock'

    $vaultRow = $vaultLabel
    $walker = [System.Windows.Automation.TreeWalker]::ControlViewWalker
    while ($vaultRow -and $vaultRow.Current.ControlType -ne [System.Windows.Automation.ControlType]::TreeItem) {
        $vaultRow = $walker.GetParent($vaultRow)
    }
    if (-not $vaultRow) { throw 'The vault label has no accessible tree row.' }
    Send-AppKeys $vaultRow $main '+{F10}'
    $exportMenu = Wait-Ui 'the Export context-menu item' {
        foreach ($window in $desktop.FindAll($children, $byProcess)) {
            $entry = Find-Name $window "Export$ellipsis"
            if ($entry -and -not $entry.Current.IsOffscreen) { return $entry }
        }
    }
    Invoke-Control $exportMenu
    Choose-Folder 'Choose where to export (each vault gets its own subfolder here)' $dest
    $export = Wait-Ui 'the export window' { Find-AppWindow 'Export' }
    $prompt = Wait-Ui 'the collision prompt' { Find-AppWindow 'File already exists' }
    if (-not (Find-Name $prompt 'Note.txt')) { throw 'The collision prompt did not name the file.' }
    Invoke-Control (Wait-Ui 'Skip' { Find-Name $prompt 'Skip' })
    [void](Wait-Ui 'the completed export' { Find-Name $export 'Export complete.' })
    [void](Wait-Ui 'the skipped-file result' { Find-Name $export '0 exported, 1 skipped' })
    if ([IO.File]::ReadAllText($collision) -ne 'existing fixture') {
        throw 'Skipping a collision changed the destination file.'
    }
    Invoke-Control (Wait-Ui 'Close' { Find-Name $export 'Close' })
    [void](Wait-Ui 'the vault after closing export' { Find-Name $main 'NativeVault/' })
    Write-Host 'PASS Native destination picker, conflict prompt, and preserved destination'

    Close-SmokeApp $gui
    $gui = $null
    $gui = Start-Process -FilePath $GuiExe -WorkingDirectory $fixture -WindowStyle Normal -PassThru -ArgumentList '"NativeVaul?"'
    $byProcess = [System.Windows.Automation.PropertyCondition]::new($processProperty, $gui.Id)
    $unlock = Wait-Ui 'the startup password prompt' { Find-AppWindow 'Unlock vaults' }
    if (-not (Find-Name $unlock 'NativeVault')) { throw 'The startup dialog did not name the requested vault.' }
    $edit = Wait-Ui 'the startup password field' { Find-Id $unlock 'PasswordInput' }
    Send-AppKeys $edit $unlock $password
    Invoke-Control (Wait-Ui 'startup Unlock' { Find-Name $unlock 'Unlock' })
    [void](Wait-Ui 'the manually unlocked startup vault' { Find-AppWindow ("NativeVault " + [char]0x2014 + " MangoSeal") })
    Write-Host 'PASS Single-vault startup glob prompts for a password'

    Close-SmokeApp $gui
    $gui = $null
    $secondVault = Join-Path $fixture 'NativeVault Second'
    [void][IO.Directory]::CreateDirectory($secondVault)
    $password | & $cli @cliArgs seal $secondVault --kdf-mem=8 --kdf-time=1 --kdf-lanes=1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not seal the second disposable vault.' }

    $plain = Join-Path $fixture 'NativeVault Plain'
    [void][IO.Directory]::CreateDirectory($plain)
    [IO.File]::WriteAllText((Join-Path $plain 'mango.db'), 'ordinary user data')
    $pattern = Join-Path $fixture 'NativeVault*'
    $launchArgs = '"{0}" "./NativeVault" --password "{1}"' -f $pattern, $password
    $gui = Start-Process -FilePath $GuiExe -WorkingDirectory $fixture -WindowStyle Normal -PassThru -ArgumentList $launchArgs
    $byProcess = [System.Windows.Automation.PropertyCondition]::new($processProperty, $gui.Id)
    $main = Wait-Ui 'both startup vaults to unlock' { Find-AppWindow ("2 vaults " + [char]0x2014 + " MangoSeal") }
    [void](Wait-Ui 'the vault with a spaced path' { Find-Name $main 'NativeVault Second/' })
    Write-Host 'PASS Startup glob finds sealed vaults and deduplicates overlapping paths'

    Close-SmokeApp $gui
    $gui = $null
    $gui = Start-Process -FilePath $GuiExe -WorkingDirectory $fixture -WindowStyle Normal -PassThru -ArgumentList '"NativeVault" --password=wrong'
    $byProcess = [System.Windows.Automation.PropertyCondition]::new($processProperty, $gui.Id)
    $unlock = Wait-Ui 'the failed startup unlock' { Find-AppWindow 'Unlock vaults' }
    [void](Wait-Ui 'the rejected startup password' { Find-Name $unlock 'Wrong password' })
    [void](Wait-Ui 'the retry password field' {
        $retryField = Find-Id $unlock 'PasswordInput'
        if ($retryField -and $retryField.Current.IsEnabled -and -not $retryField.Current.IsOffscreen) { $retryField }
    })
    Write-Host 'PASS A rejected startup password opens the normal retry prompt'

    Close-SmokeApp $gui
    $gui = $null
    $gui = Start-Process -FilePath $GuiExe -WorkingDirectory $fixture -WindowStyle Normal -PassThru -ArgumentList '"Missing*"'
    $byProcess = [System.Windows.Automation.PropertyCondition]::new($processProperty, $gui.Id)
    $main = Wait-Ui 'the startup window for an unmatched glob' { Find-AppWindow 'MangoSeal' }
    [void](Wait-Ui 'the unmatched-glob message' {
        foreach ($element in $main.FindAll($descendants, [System.Windows.Automation.Condition]::TrueCondition)) {
            if ($element.Current.Name -like 'No sealed vaults match *Missing*') { return $element }
        }
    })
    if (Find-AppWindow 'Unlock vaults') { throw 'An unmatched glob opened the password prompt.' }
    Write-Host 'PASS Unmatched startup glob reports the pattern'
} finally {
    Close-SmokeApp $gui
    if (Test-Path -LiteralPath $fixture) {
        $created = Get-Item -LiteralPath $fixture
        if ($created.Parent.FullName.TrimEnd('\') -ne $tempParent -or $created.Name -ne $fixtureName -or
            ($created.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Refusing to remove a directory outside the smoke fixture.'
        }
        Remove-Item -LiteralPath $created.FullName -Recurse -Force
    }
}

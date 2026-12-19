# Download & Install

## Downloads

Pick your platform below — each link downloads the current release. Browse
[all releases and notes](https://github.com/Luke-Tomasello/MangoSeal/releases) for
version history. Both packages include the .NET runtime.

| Platform | Desktop app | Command line |
| --- | --- | --- |
| Windows x64 | [Desktop](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-Desktop-win-x64.zip) | [Command line](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-win-x64.zip) |
| Linux x64 | [Desktop](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-Desktop-linux-x64.zip) *(beta)* | [Command line](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-linux-x64.zip) |
| macOS, Intel | [Desktop](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-Desktop-osx-x64.zip) *(beta)* | [Command line](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-osx-x64.zip) |
| macOS, Apple silicon | [Desktop](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-Desktop-osx-arm64.zip) *(beta)* | [Command line](https://github.com/Luke-Tomasello/MangoSeal/releases/latest/download/MangoSeal-osx-arm64.zip) |

The Linux and macOS **desktop** apps are marked *beta*: same codebase as the
Windows desktop app and verified to build on each — we just haven't run them on
those platforms ourselves yet, so let us know if anything hiccups. The command
line tool is stable on all four.

Unzip the package before running it.

- **Windows** opens `MangoSeal.Gui.exe` for the desktop app. Run `mangoseal.exe`
  from a terminal for the CLI. Windows SmartScreen may warn about the unsigned
  executables.
- **Linux** runs `./MangoSeal.Gui` from the extracted desktop folder, or
  `./mangoseal` from the CLI folder. The desktop app uses X11 (XWayland works on
  Wayland desktops). See [Avalonia's Linux dependencies](https://docs.avaloniaui.net/docs/deployment/linux)
  if your distribution lacks the required system libraries.
- **macOS** opens `MangoSeal.app` from the desktop archive. The command-line
  archive contains `mangoseal` for use in Terminal. The macOS builds use ad hoc
  signing and macOS may require approval to open the downloaded app.

## Build from source

The solution builds with the **.NET 8 SDK** or newer. Argon2 is included as
source. The desktop and GUI test projects restore their packages from NuGet.

```powershell
git clone https://github.com/Luke-Tomasello/MangoSeal.git
cd MangoSeal
dotnet build MangoSeal.sln -c Release
```

To produce a single self-contained executable like the release:

```powershell
dotnet publish MangoSeal.csproj -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true
```

The source is cross-platform; substitute `linux-x64`, `osx-x64`, or `osx-arm64` for `win-x64`
to build for those platforms.

## Run the desktop app from source

```powershell
dotnet run --project MangoSeal.Gui/MangoSeal.Gui.csproj -c Release
```

See [Browsing sealed trees](Browsing-Sealed-Trees#desktop-browser) to open a vault.

## Verify the command line

```
mangoseal seal   "C:\path\to\a\test\folder"
mangoseal unseal "C:\path\to\a\test\folder"
```

Enter the same password at both prompts. The folder should come back exactly as it started. See [Getting Started](Getting-Started) for
the full walkthrough.

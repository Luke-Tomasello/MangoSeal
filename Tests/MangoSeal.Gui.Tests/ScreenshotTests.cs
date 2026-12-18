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

using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Media.Imaging;
using Avalonia.Styling;
using Xunit;
using static MangoSeal.Gui.Tests.HeadlessUi;

namespace MangoSeal.Gui.Tests;

public sealed class ScreenshotTests
{
    [AvaloniaTheory]
    [InlineData("light")]
    [InlineData("dark")]
    public async Task RenderWindowAndDialogsInEachTheme(string themeName)
    {
        using var vaults = new VaultFixture();
        string healthyPath = vaults.Seal("Sample");
        string damagedPath = vaults.SealWithDamagedBranch("Damaged");
        using var healthy = vaults.Open(healthyPath);
        using var damaged = vaults.Open(damagedPath);
        var app = Assert.IsType<App>(Application.Current);
        var previous = app.RequestedThemeVariant;
        var theme = themeName == "dark" ? ThemeVariant.Dark : ThemeVariant.Light;
        app.RequestedThemeVariant = theme;
        var window = OpenWindow();
        try
        {
            Model(window).OpenDomain([healthy]);
            await RenderedLabel(window, "Documents/");
            string output = Environment.GetEnvironmentVariable("MANGOSEAL_GUI_SCREENSHOTS") ??
                vaults.InFixture("Screenshots");
            Directory.CreateDirectory(output);
            Capture(window, "window");

            MenuClick(Control<MenuItem>(window, "HelpAbout"));
            var about = await Modal<AboutDialog>(window);
            await RenderedLabel(about, "MangoSeal");
            Capture(about, "about");
            Click(about, Button(about, "OK"));
            await WaitFor(() => !about.IsVisible, "closing About MangoSeal");

            var unlock = new DomainUnlockDialog([healthyPath, damagedPath]);
            var unlockResult = unlock.ShowDialog<IReadOnlyList<MangoSeal.Core.VaultSession>?>(window);
            await RenderedLabel(unlock, "Unlock 2 vaults");
            Capture(unlock, "unlock");
            Click(unlock, Button(unlock, "Cancel"));
            Assert.Null(await unlockResult);

            var test = new TestDialog([healthy, damaged], quick: false);
            var testResult = test.ShowDialog(window);
            await Finished(test);
            Capture(test, "integrity");
            await CloseResult(test);
            await testResult;

            string destination = vaults.InFixture("Destination");
            Directory.CreateDirectory(destination);
            File.WriteAllText(Path.Combine(destination, "root.txt"), "previous");
            var extract = new ExtractDialog([new ExtractJob(healthy, [], destination)]);
            var extractResult = extract.ShowDialog(window);
            var conflict = await Modal<ConflictDialog>(extract);
            Capture(conflict, "conflict");
            Click(conflict, Button(conflict, "Skip All"));
            await Finished(extract);
            Capture(extract, "export");
            await CloseResult(extract);
            await extractResult;

            var picker = new PickerStub();
            picker.Choose(vaults.InFixture("Trip Photos"), vaults.InFixture("Work Records"));
            MenuClick(Control<MenuItem>(window, "FileSeal"));
            var seal = await Modal<VaultConversionDialog>(window);
            await RenderedLabel(seal, "Seal 2 folders in place");
            Capture(seal, "seal");
            Click(seal, Button(seal, "Cancel"));
            await WaitFor(() => !seal.IsVisible, "closing Seal Folders");

            Model(window).OpenDomain([vaults.Open(healthyPath), vaults.Open(damagedPath)]);
            MenuClick(Control<MenuItem>(window, "VaultUnseal"));
            var unseal = await Modal<VaultConversionDialog>(window);
            Click(unseal, Control<Button>(unseal, "SelectAllButton"));
            await RenderedLabel(unseal, "Unseal 2 vaults in place");
            Capture(unseal, "unseal");
            Click(unseal, Button(unseal, "Cancel"));
            await WaitFor(() => !unseal.IsVisible, "closing Unseal in Place");

            void Capture(Window source, string name)
            {
                Assert.Equal(theme, source.ActualThemeVariant);
                using var frame = source.CaptureRenderedFrame();
                Assert.NotNull(frame);
                Assert.True(frame.PixelSize.Width > 0 && frame.PixelSize.Height > 0);
                string file = Path.Combine(output, $"{name}-{themeName}.png");
                // Do not replace anyone's existing artifact when an explicit directory is supplied.
                using var png = new FileStream(file, FileMode.CreateNew, FileAccess.Write);
                frame.Save(png, PngBitmapEncoderOptions.Default);
                Assert.True(png.Length > 1000);
            }
        }
        finally
        {
            Close(window);
            app.RequestedThemeVariant = previous;
        }
    }
}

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

using System.Reflection;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace MangoSeal.Gui
{
    public partial class AboutDialog : Window
    {
        public AboutDialog()
        {
            InitializeComponent();
            DataContext = this;
        }

        public string VersionText { get; } =
            $"Version {typeof(AboutDialog).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion}";

        public string ProductDetailsText { get; } = $"""
            © {DateTime.UtcNow.Year} Tomasello Software
            Author: Luke Tomasello
            Email: luke@tomasello.com
            Created: July 2025
            License: GNU GPL v3 or later. See LICENSE.txt for details.
            """;

        public string ThirdPartyText { get; } = """
            Includes Isopoh.Cryptography.Argon2 by Michael Heyman.
            The desktop app uses Avalonia UI (MIT).

            See THIRD-PARTY-NOTICES.md for bundled software credits.
            """;

        private void OnClose(object? sender, RoutedEventArgs e) => Close();
    }
}

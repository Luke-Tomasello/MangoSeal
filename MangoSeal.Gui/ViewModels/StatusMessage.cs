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

namespace MangoSeal.Gui.ViewModels
{
    public enum StatusTone
    {
        Information,
        Success,
        Warning,
        Error,
    }

    public sealed record StatusMessage(string Text, StatusTone Tone = StatusTone.Information)
    {
        public bool IsSuccess => Tone == StatusTone.Success;
        public bool IsWarning => Tone == StatusTone.Warning;
        public bool IsError => Tone == StatusTone.Error;

        public static StatusMessage Timed(string text, TimeSpan elapsed, StatusTone tone) =>
            new($"{text.TrimEnd('.')} · {FormatElapsed(elapsed)}", tone);

        private static string FormatElapsed(TimeSpan elapsed)
        {
            if (elapsed.TotalSeconds < 1)
                return "<1 sec";
            if (elapsed.TotalHours >= 1)
                return $"{(int)elapsed.TotalHours:n0} hr {elapsed.Minutes} min {elapsed.Seconds} sec";
            return elapsed.TotalMinutes >= 1
                ? $"{elapsed.Minutes} min {elapsed.Seconds} sec"
                : $"{elapsed.Seconds} sec";
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Terminal colour themes. These are ANSI palette DATA — sixteen colours plus a
// background, foreground, cursor and selection per theme — the same kind of
// fixed palette a chart uses, so they live here as literals (recorded in the
// visual-language ledger) rather than as app theme tokens. The palettes are the
// published ones (Catppuccin Mocha, Tokyo Night, GitHub Dark, Nord, GitHub
// Light): colour values carry no licence obligation, and nothing here is copied
// code.
//
// `chrome` is what the workspace around the terminal (tabs, toolbar, status
// bar) uses, so the whole console reads as one surface in every theme.

import type { ITheme } from "@xterm/xterm";

export type TerminalThemeId = "catppuccin-mocha" | "tokyo-night" | "github-dark" | "nord" | "light";

export interface TerminalTheme {
  id: TerminalThemeId;
  label: string;
  dark: boolean;
  xterm: ITheme;
  chrome: { bg: string; surface: string; border: string; fg: string; muted: string; accent: string };
}

export const TERMINAL_THEMES: TerminalTheme[] = [
  {
    id: "catppuccin-mocha",
    label: "Catppuccin Mocha",
    dark: true,
    xterm: {
      background: "#1e1e2e", foreground: "#cdd6f4", cursor: "#f5e0dc", cursorAccent: "#1e1e2e",
      selectionBackground: "#585b7099",
      black: "#45475a", red: "#f38ba8", green: "#a6e3a1", yellow: "#f9e2af",
      blue: "#89b4fa", magenta: "#f5c2e7", cyan: "#94e2d5", white: "#bac2de",
      brightBlack: "#585b70", brightRed: "#f38ba8", brightGreen: "#a6e3a1", brightYellow: "#f9e2af",
      brightBlue: "#89b4fa", brightMagenta: "#f5c2e7", brightCyan: "#94e2d5", brightWhite: "#a6adc8",
    },
    chrome: { bg: "#181825", surface: "#1e1e2e", border: "#313244", fg: "#cdd6f4", muted: "#9399b2", accent: "#89b4fa" },
  },
  {
    id: "tokyo-night",
    label: "Tokyo Night",
    dark: true,
    xterm: {
      background: "#1a1b26", foreground: "#c0caf5", cursor: "#c0caf5", cursorAccent: "#1a1b26",
      selectionBackground: "#33467c99",
      black: "#15161e", red: "#f7768e", green: "#9ece6a", yellow: "#e0af68",
      blue: "#7aa2f7", magenta: "#bb9af7", cyan: "#7dcfff", white: "#a9b1d6",
      brightBlack: "#414868", brightRed: "#f7768e", brightGreen: "#9ece6a", brightYellow: "#e0af68",
      brightBlue: "#7aa2f7", brightMagenta: "#bb9af7", brightCyan: "#7dcfff", brightWhite: "#c0caf5",
    },
    chrome: { bg: "#16161e", surface: "#1a1b26", border: "#292e42", fg: "#c0caf5", muted: "#787c99", accent: "#7aa2f7" },
  },
  {
    id: "github-dark",
    label: "GitHub Dark",
    dark: true,
    xterm: {
      background: "#0d1117", foreground: "#e6edf3", cursor: "#2f81f7", cursorAccent: "#0d1117",
      selectionBackground: "#264f7899",
      black: "#484f58", red: "#ff7b72", green: "#3fb950", yellow: "#d29922",
      blue: "#58a6ff", magenta: "#bc8cff", cyan: "#39c5cf", white: "#b1bac4",
      brightBlack: "#6e7681", brightRed: "#ffa198", brightGreen: "#56d364", brightYellow: "#e3b341",
      brightBlue: "#79c0ff", brightMagenta: "#d2a8ff", brightCyan: "#56d4dd", brightWhite: "#ffffff",
    },
    chrome: { bg: "#010409", surface: "#0d1117", border: "#21262d", fg: "#e6edf3", muted: "#8b949e", accent: "#2f81f7" },
  },
  {
    id: "nord",
    label: "Nord",
    dark: true,
    xterm: {
      background: "#2e3440", foreground: "#d8dee9", cursor: "#d8dee9", cursorAccent: "#2e3440",
      selectionBackground: "#434c5ecc",
      black: "#3b4252", red: "#bf616a", green: "#a3be8c", yellow: "#ebcb8b",
      blue: "#81a1c1", magenta: "#b48ead", cyan: "#88c0d0", white: "#e5e9f0",
      brightBlack: "#4c566a", brightRed: "#bf616a", brightGreen: "#a3be8c", brightYellow: "#ebcb8b",
      brightBlue: "#81a1c1", brightMagenta: "#b48ead", brightCyan: "#8fbcbb", brightWhite: "#eceff4",
    },
    chrome: { bg: "#272c36", surface: "#2e3440", border: "#3b4252", fg: "#d8dee9", muted: "#8a93a5", accent: "#88c0d0" },
  },
  {
    id: "light",
    label: "Light",
    dark: false,
    xterm: {
      background: "#ffffff", foreground: "#1f2328", cursor: "#0969da", cursorAccent: "#ffffff",
      selectionBackground: "#b6e3ffcc",
      black: "#24292f", red: "#cf222e", green: "#116329", yellow: "#4d2d00",
      blue: "#0969da", magenta: "#8250df", cyan: "#1b7c83", white: "#6e7781",
      brightBlack: "#57606a", brightRed: "#a40e26", brightGreen: "#1a7f37", brightYellow: "#633c01",
      brightBlue: "#218bff", brightMagenta: "#a475f9", brightCyan: "#3192aa", brightWhite: "#8c959f",
    },
    chrome: { bg: "#f6f8fa", surface: "#ffffff", border: "#d0d7de", fg: "#1f2328", muted: "#59636e", accent: "#0969da" },
  },
];

export const DEFAULT_THEME: TerminalThemeId = "catppuccin-mocha";

export function themeById(id: string | undefined): TerminalTheme {
  return TERMINAL_THEMES.find((t) => t.id === id) ?? TERMINAL_THEMES[0];
}

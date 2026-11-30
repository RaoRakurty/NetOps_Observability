// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// The real session dependencies: xterm.js and its add-ons (all MIT). Imported
// only by the lazily loaded terminal chunk, so none of this reaches the main
// bundle.

import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { SearchAddon } from "@xterm/addon-search";
import { Unicode11Addon } from "@xterm/addon-unicode11";
import { WebLinksAddon } from "@xterm/addon-web-links";
import { WebglAddon } from "@xterm/addon-webgl";
import "@xterm/xterm/css/xterm.css";
import type { SessionDeps, TerminalLike } from "./session";

/** WebGL2 is what the WebGL renderer needs; without it the DOM renderer runs. */
function hasWebGL2(): boolean {
  try { return !!document.createElement("canvas").getContext("webgl2"); } catch { return false; }
}

export function xtermDeps(api: { deviceSSHTicket(id: string): Promise<{ ticket: string }> }): SessionDeps {
  return {
    getTicket: (id) => api.deviceSSHTicket(id),
    openSocket: (url) => new WebSocket(url),
    createTerminal: (opts) => new Terminal(opts) as unknown as TerminalLike,
    // Wait (briefly) for the first family in the stack, so the grid is measured
    // with the real glyphs; give up after 1.5 s rather than block the session.
    fontsReady: async (css, size) => {
      const first = css.split(",")[0].trim();
      if (!document.fonts?.load) return;
      await Promise.race([document.fonts.load(`${size}px ${first}`), new Promise((r) => setTimeout(r, 1500))]);
    },
    addons: async () => ({
      fit: new FitAddon(),
      search: new SearchAddon(),
      extras: [
        new Unicode11Addon(),
        // Links in device output open in a new tab, never with an opener.
        new WebLinksAddon((_e, uri) => { window.open(uri, "_blank", "noopener,noreferrer"); }),
      ],
      webgl: hasWebGL2() ? () => new WebglAddon() : null,
    }),
  };
}

// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// TerminalWorkspace — the SSH console: a dock at the bottom of the app with
// session tabs, split panes, search, snippets, settings, fullscreen and a status
// bar. The page behind it stays usable, so "Connect" on another device adds a
// tab instead of replacing the session.
//
// Keyboard (focus anywhere in the console):
//   Ctrl+Shift+T new tab · Ctrl+Shift+W close tab · Ctrl+Tab / Ctrl+Shift+Tab
//   switch tab · Ctrl+Shift+D split · Ctrl+Shift+F find · Ctrl+Shift+C copy
//   selection · Ctrl+= / Ctrl+- text size · Ctrl+Shift+Enter fullscreen.
// Everything else — Tab completion, Ctrl+C, arrows, function keys — goes to
// the device unchanged.

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from "react";
import Icon from "../components/Icon";
import { TerminalSession, type SessionDeps } from "./session";
import TerminalPane, { type PaneDevice } from "./TerminalPane";
import { PasteConfirm, SearchBar, SettingsPanel, SnippetsPanel, StatusBar, phaseTone, phaseWord } from "./panels";
import { loadPrefs, loadSnippets, savePrefs, saveSnippets, type Snippet, type TerminalPrefs } from "./prefs";
import { themeById } from "./themes";
import "./terminal.css";

type Pane = { id: string; device: PaneDevice; session: TerminalSession };
type Tab = { id: string; panes: Pane[]; split: "row" | "col"; active: string };
type Popover = "snippets" | "settings" | null;

export const MAX_SESSIONS = 12;
const HEIGHT_KEY = "correlix.terminal.height.v1";
let seq = 0;
const uid = (p: string) => `${p}-${(++seq).toString(36)}`;

function TabLabel({ pane }: { pane: Pane }) {
  const st = useSyncExternalStore(pane.session.subscribe, pane.session.getState);
  return (
    <>
      <span className="ct-dot" data-tone={phaseTone(st.phase)} aria-hidden />
      <span className="ct-tab-name">{pane.device.name}</span>
      <span className="sr-only">, {phaseWord(st)}</span>
    </>
  );
}

export interface TerminalRequest { device: PaneDevice; nonce: number }

export default function TerminalWorkspace({ request, deps, onClose }: {
  /** Each new nonce opens a tab for that device. */
  request: TerminalRequest;
  deps: SessionDeps;
  onClose: () => void;
}) {
  const [prefs, setPrefsState] = useState<TerminalPrefs>(loadPrefs);
  const [snippets, setSnippetsState] = useState<Snippet[]>(loadSnippets);
  const [tabs, setTabs] = useState<Tab[]>([]);
  const [activeTab, setActiveTab] = useState<string>("");
  const [popover, setPopover] = useState<Popover>(null);
  const [searching, setSearching] = useState(false);
  const [paste, setPaste] = useState<{ text: string; accept: () => void } | null>(null);
  const [maximised, setMaximised] = useState(false);
  // Minimised: only the tab bar stays, so the whole page is reachable behind it.
  const [minimised, setMinimised] = useState(false);
  const [height, setHeight] = useState<number>(() => {
    const n = Number(localStorage.getItem(HEIGHT_KEY));
    return Number.isFinite(n) && n >= 220 ? n : 420;
  });
  const [lastUser, setLastUser] = useState<Record<string, string>>({});
  const [limitNote, setLimitNote] = useState(false);
  const root = useRef<HTMLDivElement | null>(null);
  // Dock over the page area only, so the menu stays usable beside it.
  const [left, setLeft] = useState(0);
  useLayoutEffect(() => {
    const measure = () => setLeft(Math.max(0, document.getElementById("main-content")?.getBoundingClientRect().left ?? 0));
    measure();
    window.addEventListener("resize", measure);
    const main = document.getElementById("main-content");
    const ro = typeof ResizeObserver !== "undefined" && main ? new ResizeObserver(measure) : null;
    if (ro && main) ro.observe(main);
    return () => { window.removeEventListener("resize", measure); ro?.disconnect(); };
  }, []);
  const tabsRef = useRef<Tab[]>([]);
  tabsRef.current = tabs;

  const theme = themeById(prefs.theme);
  const setPrefs = useCallback((p: TerminalPrefs) => {
    setPrefsState(p);
    savePrefs(p);
    for (const t of tabsRef.current) for (const pane of t.panes) pane.session.applyPrefs(p);
  }, []);
  const setSnippets = (s: Snippet[]) => { setSnippetsState(s); saveSnippets(s); };

  const count = () => tabsRef.current.reduce((n, t) => n + t.panes.length, 0);
  const newPane = useCallback((device: PaneDevice): Pane | null => {
    if (count() >= MAX_SESSIONS) { setLimitNote(true); return null; }
    const session = new TerminalSession(device.id, prefs, deps);
    session.onPasteRequest = (text, accept) => setPaste({ text, accept });
    return { id: uid("pane"), device, session };
  // prefs read at creation; later changes go through applyPrefs
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deps]);

  const openTab = useCallback((device: PaneDevice) => {
    const pane = newPane(device);
    if (!pane) return;
    const tab: Tab = { id: uid("tab"), panes: [pane], split: "row", active: pane.id };
    setTabs((t) => [...t, tab]);
    setActiveTab(tab.id);
  }, [newPane]);

  // A request from the page (Connect on a device) opens a tab.
  const lastNonce = useRef<number>(-1);
  useEffect(() => {
    if (request.nonce === lastNonce.current) return;
    lastNonce.current = request.nonce;
    setMinimised(false);
    openTab(request.device);
  }, [request, openTab]);

  // Dispose every session when the console unmounts.
  useEffect(() => () => { for (const t of tabsRef.current) for (const p of t.panes) p.session.dispose(); }, []);

  const tab = tabs.find((t) => t.id === activeTab) ?? tabs[0];
  const activePane = tab?.panes.find((p) => p.id === tab.active) ?? tab?.panes[0] ?? null;

  const closeTab = useCallback((id: string) => {
    setTabs((ts) => {
      const t = ts.find((x) => x.id === id);
      t?.panes.forEach((p) => p.session.dispose());
      const rest = ts.filter((x) => x.id !== id);
      if (rest.length === 0) setTimeout(onClose, 0);
      else if (id === activeTab) setActiveTab(rest[Math.max(0, ts.findIndex((x) => x.id === id) - 1)].id);
      return rest;
    });
    setLimitNote(false);
  }, [activeTab, onClose]);

  const split = useCallback((dir: "row" | "col") => {
    if (!tab || !activePane) return;
    if (tab.panes.length >= 2) {
      setTabs((ts) => ts.map((t) => (t.id === tab.id ? { ...t, split: dir } : t)));
      return;
    }
    const pane = newPane(activePane.device);
    if (!pane) return;
    setTabs((ts) => ts.map((t) => (t.id === tab.id ? { ...t, panes: [...t.panes, pane], split: dir, active: pane.id } : t)));
  }, [tab, activePane, newPane]);

  const closePane = useCallback((paneId: string) => {
    if (!tab) return;
    if (tab.panes.length === 1) { closeTab(tab.id); return; }
    tab.panes.find((p) => p.id === paneId)?.session.dispose();
    setTabs((ts) => ts.map((t) => {
      if (t.id !== tab.id) return t;
      const panes = t.panes.filter((p) => p.id !== paneId);
      return { ...t, panes, active: panes[0].id };
    }));
  }, [tab, closeTab]);

  const toggleFullscreen = useCallback(() => {
    const el = root.current;
    if (!el) return;
    if (document.fullscreenElement) { void document.exitFullscreen?.(); return; }
    if (el.requestFullscreen) el.requestFullscreen().catch(() => setMaximised((m) => !m));
    else setMaximised((m) => !m);
  }, []);
  useEffect(() => {
    const on = () => { for (const t of tabsRef.current) for (const p of t.panes) p.session.fitNow(); };
    document.addEventListener("fullscreenchange", on);
    return () => document.removeEventListener("fullscreenchange", on);
  }, []);

  // Workspace shortcuts — only the combinations listed above are taken.
  const onKey = (e: React.KeyboardEvent) => {
    const mod = e.ctrlKey || e.metaKey;
    if (!mod) return;
    const k = e.key.toLowerCase();
    const take = () => { e.preventDefault(); e.stopPropagation(); };
    if (e.shiftKey && k === "t" && activePane) { take(); openTab(activePane.device); }
    else if (e.shiftKey && k === "w" && tab) { take(); closeTab(tab.id); }
    else if (e.shiftKey && k === "d") { take(); split(tab?.split === "row" ? "col" : "row"); }
    else if (e.shiftKey && k === "f") { take(); setSearching(true); }
    else if (e.shiftKey && k === "c" && activePane) { take(); activePane.session.copySelection(); }
    else if (e.shiftKey && k === "enter") { take(); toggleFullscreen(); }
    else if (k === "tab" && tabs.length > 1 && tab) {
      take();
      const i = tabs.findIndex((t) => t.id === tab.id);
      setActiveTab(tabs[(i + (e.shiftKey ? -1 : 1) + tabs.length) % tabs.length].id);
    } else if ((k === "=" || k === "+") && !e.shiftKey) { take(); setPrefs({ ...prefs, fontSize: Math.min(18, prefs.fontSize + 1) }); }
    else if (k === "-" && !e.shiftKey) { take(); setPrefs({ ...prefs, fontSize: Math.max(11, prefs.fontSize - 1) }); }
  };

  // Drag the top edge to resize the dock.
  const startDrag = (e: React.PointerEvent) => {
    e.preventDefault();
    const startY = e.clientY, startH = height;
    const move = (ev: PointerEvent) => setHeight(Math.min(window.innerHeight - 80, Math.max(220, startH + (startY - ev.clientY))));
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      setHeight((h) => { localStorage.setItem(HEIGHT_KEY, String(h)); return h; });
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };

  // Reserve the dock's height under the page, so every row can still scroll
  // above the console and be clicked (Connect on another device adds a tab).
  useEffect(() => {
    const main = document.getElementById("main-content");
    if (!main || maximised) return;
    const prev = main.style.paddingBottom;
    main.style.paddingBottom = `${(minimised ? 36 : height) + 16}px`;
    return () => { main.style.paddingBottom = prev; };
  }, [height, maximised, minimised]);

  const vars = useMemo(() => ({
    "--ct-bg": theme.chrome.bg, "--ct-surface": theme.chrome.surface, "--ct-border": theme.chrome.border,
    "--ct-fg": theme.chrome.fg, "--ct-muted": theme.chrome.muted, "--ct-accent": theme.chrome.accent,
    height: maximised ? undefined : minimised ? "auto" : `${height}px`,
    left: maximised ? undefined : `${left}px`,
  }) as React.CSSProperties, [theme, height, maximised, minimised, left]);

  return (
    <div ref={root} className={`ct-dock${maximised ? " max" : ""}${minimised && !maximised ? " min" : ""}${theme.dark ? " dark" : " light"}`} style={vars}
      role="region" aria-label="SSH console" onKeyDownCapture={onKey} data-testid="terminal-workspace">
      {!maximised && !minimised && <div className="ct-grip" onPointerDown={startDrag} role="separator" aria-orientation="horizontal" aria-label="Resize console" />}
      <header className="ct-bar">
        <div className="ct-tabs" role="tablist" aria-label="Sessions">
          {tabs.map((t) => (
            <div key={t.id} className={`ct-tab${t.id === tab?.id ? " active" : ""}`}>
              <button type="button" role="tab" aria-selected={t.id === tab?.id} className="ct-tab-btn" onClick={() => setActiveTab(t.id)} data-testid="terminal-tab">
                <TabLabel pane={t.panes[0]} />
                {t.panes.length > 1 && <span className="ct-tab-split" title="Split">2</span>}
              </button>
              <button type="button" className="ct-tab-x" aria-label={`Close ${t.panes[0].device.name}`} title="Close tab (Ctrl+Shift+W)" onClick={() => closeTab(t.id)}><Icon name="close" size={12} /></button>
            </div>
          ))}
          {activePane && (
            <button type="button" className="ct-icon ct-newtab" aria-label="New tab" title="New tab (Ctrl+Shift+T)" onClick={() => openTab(activePane.device)}><Icon name="plus" size={15} /></button>
          )}
        </div>
        <div className="ct-tools">
          <button type="button" className={`ct-icon${searching ? " on" : ""}`} aria-label="Find" title="Find (Ctrl+Shift+F)" onClick={() => setSearching((s) => !s)} disabled={!activePane}><Icon name="search" size={15} /></button>
          <button type="button" className={`ct-icon${popover === "snippets" ? " on" : ""}`} aria-label="Snippets" title="Snippets" aria-expanded={popover === "snippets"} onClick={() => setPopover(popover === "snippets" ? null : "snippets")}><Icon name="list" size={15} /></button>
          <button type="button" className="ct-icon" aria-label="Split side by side" title="Split side by side (Ctrl+Shift+D)" onClick={() => split("row")} disabled={!activePane}><Icon name="split-h" size={15} /></button>
          <button type="button" className="ct-icon" aria-label="Split top and bottom" title="Split top and bottom" onClick={() => split("col")} disabled={!activePane}><Icon name="split-v" size={15} /></button>
          <button type="button" className={`ct-icon${popover === "settings" ? " on" : ""}`} aria-label="Terminal settings" title="Settings" aria-expanded={popover === "settings"} onClick={() => setPopover(popover === "settings" ? null : "settings")}><Icon name="settings" size={15} /></button>
          {!maximised && (
            <button type="button" className="ct-icon" aria-label={minimised ? "Restore console" : "Minimise console"} title={minimised ? "Restore" : "Minimise"}
              onClick={() => { setMinimised((m) => !m); setPopover(null); setTimeout(() => { for (const t of tabsRef.current) for (const p of t.panes) p.session.fitNow(); }, 0); }}>
              <Icon name={minimised ? "chevron-up" : "chevron-down"} size={15} />
            </button>
          )}
          <button type="button" className="ct-icon" aria-label="Fullscreen" title="Fullscreen (Ctrl+Shift+Enter)" onClick={() => { setMinimised(false); toggleFullscreen(); }}><Icon name={maximised ? "minimize" : "maximize"} size={15} /></button>
          <button type="button" className="ct-icon" aria-label="Close console" title="Close all sessions" onClick={onClose}><Icon name="close" size={15} /></button>
        </div>
        {popover === "snippets" && (
          <SnippetsPanel snippets={snippets} onChange={setSnippets} onClose={() => setPopover(null)}
            onUse={(s) => { activePane?.session.type(s.command); setPopover(null); }} />
        )}
        {popover === "settings" && <SettingsPanel prefs={prefs} onChange={setPrefs} onClose={() => setPopover(null)} />}
      </header>

      {limitNote && <div className="ct-limit" role="status">{MAX_SESSIONS} sessions are open. Close one to open another.</div>}

      <div className="ct-body" onMouseDown={() => setPopover(null)}>
        {tabs.map((t) => (
          <div key={t.id} className={`ct-split ct-split-${t.split}`} hidden={t.id !== tab?.id}>
            {t.panes.map((p) => (
              <div key={p.id} className="ct-cell">
                {t.panes.length > 1 && (
                  <button type="button" className="ct-icon ct-pane-x" aria-label={`Close pane ${p.device.name}`} title="Close pane" onClick={() => closePane(p.id)}><Icon name="close" size={12} /></button>
                )}
                {searching && t.id === tab?.id && p.id === t.active && <SearchBar session={p.session} onClose={() => setSearching(false)} />}
                <TerminalPane session={p.session} device={p.device} deps={deps} active={t.id === tab?.id && p.id === t.active}
                  defaultUser={lastUser[p.device.id] ?? ""}
                  onUser={(u) => setLastUser((m) => ({ ...m, [p.device.id]: u }))}
                  onActivate={() => setTabs((ts) => ts.map((x) => (x.id === t.id ? { ...x, active: p.id } : x)))} />
              </div>
            ))}
          </div>
        ))}
        {paste && (
          <PasteConfirm text={paste.text} onCancel={() => { setPaste(null); activePane?.session.focus(); }}
            onPaste={() => { paste.accept(); setPaste(null); activePane?.session.focus(); }} />
        )}
      </div>

      <StatusBar session={activePane?.session ?? null} device={activePane?.device ?? null} />
    </div>
  );
}

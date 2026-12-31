/**
 * @wgq/dsh-2fa — DSH Web Client half (lazy-CJS, zero external dependencies).
 *
 * - Real-time TOTP / HOTP / Steam Guard authenticator panel with smooth countdown ring,
 *   one-click copy, next-code preview, privacy blur, favorites & group filters.
 * - Batch import from standard `otpauth://` URIs and Google Authenticator `otpauth-migration://`.
 * - Recovery code tracker, code verification tester, audited migration URI reveal,
 *   and strong `scrypt + HKDF-SHA256 + AES-256-GCM` encrypted backup export/import.
 * - Styled natively with `@wgq/workbench-ui` tokens + automatic `--dsw-alias-*` DSH host bridge.
 */
window.__ModuleLoader__.load({
  id: '@wgq/dsh-2fa',
  factory: (require) => {
    const React = require('react');
    const { useCallback, useEffect, useMemo, useRef, useState } = React;
    const h = React.createElement;

    const PKG_NAME = '@wgq/dsh-2fa';
    const PANEL_KEY = 'wgq-2fa';
    const PANEL_LABEL = '2FA 验证器';
    const STYLE_ID = 'wgq-2fa-workbench-css';
    const API_BASE = '/2fa/api';

    const GROUP_PRESETS = ['云服务', '开发', '工作', '金融', '社交', '其他'];

    /* @workbench-css */
    const CSS = `
/* @workbench-ui:begin */
/* Synced from @wgq/workbench-ui@0.4.0 (github:wuguoqiang0820/workbench-ui-kit) — run 'npm run sync:ui' to refresh */
/* @wgq/workbench-ui · Design Tokens (Light / Dark + Automatic DSH Host Bridge)
 *
 * Single source of truth for both standalone web apps and DeepSeek Harness (DSH)
 * plugins:
 * - Inside DSH, '--wb-*' automatically inherits '--dsw-alias-*' tokens.
 * - Outside DSH, '--wb-*' falls back cleanly to the built-in Light/Dark palette
 *   (prefers-color-scheme + optional [data-theme="light"|"dark"] override).
 */

:root {
  /* Raw Light Palette */
  --wb-raw-bg: #f6f7f9;
  --wb-raw-surface-1: #ffffff;
  --wb-raw-surface-2: #eef1f6;
  --wb-raw-surface-3: #e4e8f0;
  --wb-raw-input: #ffffff;
  --wb-raw-border-1: rgba(15, 23, 42, 0.11);
  --wb-raw-border-2: rgba(15, 23, 42, 0.2);
  --wb-raw-border-3: rgba(15, 23, 42, 0.3);
  --wb-raw-text-1: #181d27;
  --wb-raw-text-2: #5c667a;
  --wb-raw-text-3: #7b869c;
  --wb-raw-brand: #2563eb;
  --wb-raw-brand-hover: #1d4ed8;
  --wb-raw-brand-fg: #ffffff;
  --wb-raw-brand-soft: rgba(37, 99, 235, 0.13);
  --wb-raw-ok: #16a34a;
  --wb-raw-ok-soft: rgba(22, 163, 74, 0.13);
  --wb-raw-warn: #d97706;
  --wb-raw-warn-soft: rgba(217, 119, 6, 0.14);
  --wb-raw-err: #dc2626;
  --wb-raw-err-soft: rgba(220, 38, 38, 0.12);
  --wb-raw-purple: #7c3aed;
  --wb-raw-purple-soft: rgba(124, 58, 237, 0.13);
  --wb-raw-hover: rgba(15, 23, 42, 0.045);
  --wb-raw-hover-danger: rgba(220, 38, 38, 0.1);
  --wb-raw-focus: rgba(37, 99, 235, 0.24);
  --wb-raw-shadow-sm: 0 1px 3px rgba(15, 23, 42, 0.07);
  --wb-raw-shadow-md: 0 8px 24px rgba(15, 23, 42, 0.09);
  --wb-raw-shadow-lg: 0 24px 60px rgba(15, 23, 42, 0.22);

  /* High-contrast Dark Terminal Surface (constant across light/dark modes) */
  --wb-term-bg: #0d1117;
  --wb-term-bar: #161b22;
  --wb-term-border: rgba(148, 163, 184, 0.22);
  --wb-term-fg: #dbe7f3;
  --wb-term-muted: #94a3b8;
  --wb-term-dot-r: #f87171;
  --wb-term-dot-y: #fbbf24;
  --wb-term-dot-g: #34d399;

  /* Semantic Bridged Tokens (prefer DSH host tokens when present) */
  --wb-bg: var(--dsw-alias-bg-base, var(--wb-raw-bg));
  --wb-surface-1: var(--dsw-alias-bg-layer-1, var(--wb-raw-surface-1));
  --wb-surface-2: var(--dsw-alias-bg-layer-2, var(--wb-raw-surface-2));
  --wb-surface-3: var(--dsw-alias-bg-layer-3, var(--wb-raw-surface-3));
  --wb-card-bg: var(--dsw-alias-settings-card-fill, var(--wb-surface-1));
  --wb-card-border: var(--dsw-alias-settings-card-stroke, var(--wb-border-1));
  --wb-input-bg: var(--dsw-alias-bg-base, var(--wb-raw-input));
  --wb-border-1: var(--dsw-alias-border-l1, var(--wb-raw-border-1));
  --wb-border-2: var(--dsw-alias-border-l2, var(--wb-raw-border-2));
  --wb-border-3: var(--dsw-alias-border-l3, var(--wb-raw-border-3));
  --wb-text-1: var(--dsw-alias-label-primary, var(--wb-raw-text-1));
  --wb-text-2: var(--dsw-alias-label-secondary, var(--wb-raw-text-2));
  --wb-text-3: var(--dsw-alias-label-tertiary, var(--wb-raw-text-3));
  --wb-brand: var(--dsw-alias-brand-primary, var(--wb-raw-brand));
  --wb-btn-primary: var(--dsw-alias-button-primary-fill, var(--wb-brand));
  --wb-btn-primary-hover: var(--dsw-alias-button-primary-hover, var(--wb-raw-brand-hover));
  --wb-btn-primary-fg: var(--dsw-alias-label-primary-foreground, var(--wb-raw-brand-fg));
  --wb-brand-soft: var(--wb-raw-brand-soft);
  --wb-ok: var(--dsw-alias-state-success-primary, var(--wb-raw-ok));
  --wb-ok-soft: var(--wb-raw-ok-soft);
  --wb-warn: var(--dsw-alias-state-warn-primary, var(--wb-raw-warn));
  --wb-warn-soft: var(--wb-raw-warn-soft);
  --wb-err: var(--dsw-alias-state-error-primary, var(--wb-raw-err));
  --wb-err-soft: var(--wb-raw-err-soft);
  --wb-purple: var(--wb-raw-purple);
  --wb-purple-soft: var(--wb-raw-purple-soft);
  --wb-hover: var(--dsw-alias-interactive-bg-hover, var(--wb-raw-hover));
  --wb-hover-danger: var(--dsw-alias-interactive-bg-hover-danger, var(--wb-raw-hover-danger));
  --wb-focus-ring: var(--dsw-focus-ring-color, var(--wb-raw-focus));
  --wb-focus-width: var(--dsw-focus-ring-width, 2px);
  --wb-elevation: var(--dsw-elevation-prominent, var(--wb-raw-shadow-lg));
  --wb-elevation-stroke: var(--dsw-elevation-stroke-color, var(--wb-border-2));
  --wb-shadow-sm: var(--wb-raw-shadow-sm);
  --wb-shadow-md: var(--wb-raw-shadow-md);
  --wb-mask-bg: rgba(15, 23, 42, 0.52);

  /* Typography, Radii & Layout Dimensions */
  --wb-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "PingFang SC", "Noto Sans CJK SC", sans-serif;
  --wb-mono: var(--dsw-font-mono, ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace);
  --wb-radius-xs: var(--dsw-radius-xs, 7px);
  --wb-radius-sm: var(--dsw-radius-sm, 8px);
  --wb-radius-md: var(--dsw-radius-md, 10px);
  --wb-radius-lg: var(--dsw-radius-lg, 14px);
  --wb-radius-xl: var(--dsw-radius-xl, 16px);
  --wb-radius-full: 999px;
  --wb-max-width: 1060px;
  --wb-sidebar-width: 232px;
  --wb-sidebar-collapsed: 68px;
  --wb-header-h: 56px;

  /* Density Spacing Tokens (override via [data-density="compact"]) */
  --wb-space-gap: 12px;
  --wb-space-card-y: 15px;
  --wb-space-card-x: 16px;
  --wb-space-cell-y: 8px;
  --wb-space-cell-x: 11px;
  --wb-space-nav-y: 9px;
  --wb-font-size: 13px;
}

:root[data-density="compact"],
[data-density="compact"] {
  --wb-space-gap: 8px;
  --wb-space-card-y: 10px;
  --wb-space-card-x: 12px;
  --wb-space-cell-y: 5px;
  --wb-space-cell-x: 9px;
  --wb-space-nav-y: 6px;
  --wb-font-size: 12.2px;
}

@media (prefers-color-scheme: dark) {
  :root:not([data-theme="light"]) {
    --wb-raw-bg: #0f1218;
    --wb-raw-surface-1: #171c27;
    --wb-raw-surface-2: #202635;
    --wb-raw-surface-3: #283043;
    --wb-raw-input: #11151e;
    --wb-raw-border-1: rgba(148, 163, 184, 0.17);
    --wb-raw-border-2: rgba(148, 163, 184, 0.3);
    --wb-raw-border-3: rgba(148, 163, 184, 0.42);
    --wb-raw-text-1: #e7ecf5;
    --wb-raw-text-2: #94a0b8;
    --wb-raw-text-3: #79859e;
    --wb-raw-brand: #4f8cff;
    --wb-raw-brand-hover: #3b7bff;
    --wb-raw-brand-soft: rgba(79, 140, 255, 0.17);
    --wb-raw-ok: #22c55e;
    --wb-raw-ok-soft: rgba(34, 197, 94, 0.16);
    --wb-raw-warn: #f59e0b;
    --wb-raw-warn-soft: rgba(245, 158, 11, 0.16);
    --wb-raw-err: #f87171;
    --wb-raw-err-soft: rgba(239, 68, 68, 0.16);
    --wb-raw-purple: #a78bfa;
    --wb-raw-purple-soft: rgba(139, 92, 246, 0.18);
    --wb-raw-hover: rgba(255, 255, 255, 0.055);
    --wb-raw-hover-danger: rgba(239, 68, 68, 0.14);
    --wb-raw-shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.32);
    --wb-raw-shadow-md: 0 8px 26px rgba(0, 0, 0, 0.32);
    --wb-raw-shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.56);
  }
}

:root[data-theme="dark"] {
  --wb-raw-bg: #0f1218;
  --wb-raw-surface-1: #171c27;
  --wb-raw-surface-2: #202635;
  --wb-raw-surface-3: #283043;
  --wb-raw-input: #11151e;
  --wb-raw-border-1: rgba(148, 163, 184, 0.17);
  --wb-raw-border-2: rgba(148, 163, 184, 0.3);
  --wb-raw-border-3: rgba(148, 163, 184, 0.42);
  --wb-raw-text-1: #e7ecf5;
  --wb-raw-text-2: #94a0b8;
  --wb-raw-text-3: #79859e;
  --wb-raw-brand: #4f8cff;
  --wb-raw-brand-hover: #3b7bff;
  --wb-raw-brand-soft: rgba(79, 140, 255, 0.17);
  --wb-raw-ok: #22c55e;
  --wb-raw-ok-soft: rgba(34, 197, 94, 0.16);
  --wb-raw-warn: #f59e0b;
  --wb-raw-warn-soft: rgba(245, 158, 11, 0.16);
  --wb-raw-err: #f87171;
  --wb-raw-err-soft: rgba(239, 68, 68, 0.16);
  --wb-raw-purple: #a78bfa;
  --wb-raw-purple-soft: rgba(139, 92, 246, 0.18);
  --wb-raw-hover: rgba(255, 255, 255, 0.055);
  --wb-raw-hover-danger: rgba(239, 68, 68, 0.14);
  --wb-raw-shadow-sm: 0 1px 3px rgba(0, 0, 0, 0.32);
  --wb-raw-shadow-md: 0 8px 26px rgba(0, 0, 0, 0.32);
  --wb-raw-shadow-lg: 0 24px 64px rgba(0, 0, 0, 0.56);
}

/* @wgq/workbench-ui · Responsive Workbench Primitives (Desktop + Mobile)
 * Requires tokens.css to be loaded before this stylesheet.
 */

.tfa-root {
  display: flex;
  flex-direction: column;
  gap: var(--wb-space-gap);
  color: var(--wb-text-1);
  font-family: var(--wb-sans);
  font-size: var(--wb-font-size);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.tfa-shell { min-height: 100vh; display: flex; flex-direction: column; background: var(--wb-bg); color: var(--wb-text-1); }
.tfa-header {
  position: sticky;
  top: 0;
  z-index: 30;
  background: var(--wb-surface-1);
  background: color-mix(in srgb, var(--wb-surface-1) 88%, transparent);
  backdrop-filter: blur(10px);
  border-bottom: 1px solid var(--wb-border-1);
}
.tfa-header-inner {
  max-width: var(--wb-max-width);
  margin: 0 auto;
  padding: 10px 20px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.tfa-main {
  width: 100%;
  max-width: var(--wb-max-width);
  margin: 0 auto;
  padding: 18px 20px 56px;
  display: flex;
  flex-direction: column;
  gap: 14px;
}

.tfa-hidden { display: none !important; }
.tfa-mono { font-family: var(--wb-mono); font-variant-numeric: tabular-nums; }
.tfa-muted { color: var(--wb-text-2); }
.tfa-subtle { color: var(--wb-text-3); }
.tfa-strong { font-weight: 600; color: var(--wb-text-1); }
.tfa-xs { font-size: 12px; }
.tfa-sm { font-size: 12.5px; }
.tfa-break { word-break: break-all; }
.tfa-truncate { white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
.tfa-clamp-2 {
  display: -webkit-box;
  -webkit-line-clamp: 2;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.tfa-clamp-3 {
  display: -webkit-box;
  -webkit-line-clamp: 3;
  -webkit-box-orient: vertical;
  overflow: hidden;
}
.tfa-center { text-align: center !important; padding: 20px 12px !important; }

/* Semantic Text Colors */
.tfa-text-brand { color: var(--wb-brand); }
.tfa-text-ok { color: var(--wb-ok); }
.tfa-text-warn { color: var(--wb-warn); }
.tfa-text-err { color: var(--wb-err); }
.tfa-text-purple { color: var(--wb-purple); }
.tfa-text-muted { color: var(--wb-text-2); }
.tfa-text-subtle { color: var(--wb-text-3); }

.tfa-stack { display: flex; flex-direction: column; gap: var(--wb-space-gap); }
.tfa-row { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.tfa-between { justify-content: space-between; }
.tfa-actions { display: flex; align-items: center; gap: 6px; flex-wrap: wrap; }
.tfa-toolbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }

@keyframes tfa-pulse {
  0%, 100% { box-shadow: 0 0 0 0 var(--wb-ok-soft); }
  60% { box-shadow: 0 0 0 5px transparent; }
}
@keyframes tfa-pop {
  from { opacity: 0; transform: translateY(6px) scale(0.985); }
  to { opacity: 1; transform: translateY(0) scale(1); }
}

/* Status Dots */
.tfa-dot { width: 8px; height: 8px; border-radius: 999px; display: inline-block; flex-shrink: 0; }
.tfa-dot-sm { width: 6px; height: 6px; border-radius: 999px; display: inline-block; flex-shrink: 0; margin-right: 4px; }
.tfa-dot.is-ok, .tfa-dot-sm.is-ok { background: var(--wb-ok); }
.tfa-dot.is-warn, .tfa-dot-sm.is-warn { background: var(--wb-warn); }
.tfa-dot.is-err, .tfa-dot-sm.is-err { background: var(--wb-err); }
.tfa-dot.is-info, .tfa-dot-sm.is-info { background: var(--wb-brand); }
.tfa-dot.is-subtle, .tfa-dot-sm.is-subtle { background: var(--wb-text-3); }
.tfa-dot.is-pulse { animation: tfa-pulse 2.2s ease-in-out infinite; }

/* 4-Card Operational Overview Hero Strip */
.tfa-hero-grid { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; }
@media (max-width: 780px) { .tfa-hero-grid { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; } }
.tfa-hero-card {
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-md);
  padding: 12px 14px;
  background: var(--wb-card-bg);
  display: flex;
  flex-direction: column;
  gap: 4px;
  min-width: 0;
  transition: border-color 0.16s ease, background 0.16s ease;
}
.tfa-hero-clickable { cursor: pointer; }
.tfa-hero-clickable:hover { border-color: var(--wb-border-3); background: var(--wb-hover); }
.tfa-hero-top { display: flex; align-items: center; justify-content: space-between; gap: 6px; min-height: 20px; }
.tfa-hero-label { font-size: 12px; color: var(--wb-text-2); font-weight: 500; }
.tfa-hero-val { font-size: 18px; font-weight: 650; letter-spacing: -0.01em; line-height: 1.25; }
.tfa-hero-sub { font-size: 11.5px; color: var(--wb-text-3); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Toggle Switch */
.tfa-switch {
  appearance: none;
  border: 0;
  padding: 2px;
  width: 34px;
  height: 20px;
  border-radius: 999px;
  background: var(--wb-border-3);
  position: relative;
  cursor: pointer;
  flex-shrink: 0;
  display: inline-flex;
  align-items: center;
  transition: background 0.18s ease, opacity 0.15s ease;
}
.tfa-switch.is-on { background: var(--wb-btn-primary); }
.tfa-switch:disabled { opacity: 0.5; cursor: default; }
.tfa-switch-thumb {
  width: 16px;
  height: 16px;
  border-radius: 999px;
  background: var(--wb-btn-primary-fg);
  box-shadow: var(--wb-shadow-sm);
  transform: translateX(0);
  transition: transform 0.18s cubic-bezier(0.4, 0, 0.2, 1);
}
.tfa-switch.is-on .tfa-switch-thumb { transform: translateX(14px); }

/* Segmented Pill Navigation & Underline Subtabs */
.tfa-topbar { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; min-width: 0; }
.tfa-seg-tabs {
  display: inline-flex;
  gap: 3px;
  padding: 3px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  max-width: 100%;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
}
.tfa-seg-tabs::-webkit-scrollbar { display: none; }
.tfa-seg-tab {
  appearance: none;
  border: 0;
  border-radius: calc(var(--wb-radius-md) - 3px);
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  gap: 6px;
  white-space: nowrap;
  flex-shrink: 0;
  transition: background 0.15s ease, color 0.15s ease, box-shadow 0.15s ease;
}
.tfa-seg-tab:hover { color: var(--wb-text-1); }
.tfa-seg-tab.is-active {
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  font-weight: 600;
  box-shadow: var(--wb-shadow-sm), 0 0 0 1px var(--wb-border-1);
}
.tfa-pill {
  font-size: 11px;
  font-weight: 600;
  padding: 0 6px;
  min-width: 18px;
  text-align: center;
  border-radius: 999px;
  background: var(--wb-surface-2);
  color: var(--wb-text-2);
}
.tfa-seg-tab.is-active .tfa-pill { background: var(--wb-brand-soft); color: var(--wb-brand); }

.tfa-subtabs {
  display: flex;
  gap: 2px;
  flex-wrap: nowrap;
  overflow-x: auto;
  -webkit-overflow-scrolling: touch;
  scrollbar-width: none;
  border-bottom: 1px solid var(--wb-border-1);
  margin: 14px 0 12px;
}
.tfa-subtabs::-webkit-scrollbar { display: none; }
.tfa-subtab {
  appearance: none;
  border: 0;
  border-bottom: 2px solid transparent;
  margin-bottom: -1px;
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 7px 12px;
  cursor: pointer;
  white-space: nowrap;
  flex-shrink: 0;
}
.tfa-subtab:hover { color: var(--wb-text-1); }
.tfa-subtab.is-active { color: var(--wb-brand); border-bottom-color: var(--wb-brand); font-weight: 600; }

/* Cards, Compact Panel, Detail Panel & KPI Grid */
.tfa-card {
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-lg);
  padding: var(--wb-space-card-y) var(--wb-space-card-x);
  background: var(--wb-card-bg);
}
.tfa-panel {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 10px 12px;
  background: var(--wb-surface-1);
}
.tfa-subcard {
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-md);
  padding: 13px 14px;
  background: var(--wb-bg);
}
.tfa-card-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }
.tfa-card-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(min(100%, 280px), 1fr)); gap: 12px; }
.tfa-detail-panel { padding: 0; overflow: hidden; overflow: clip; }
.tfa-detail-panel > *:not(.tfa-detail-banner) { margin-left: 16px; margin-right: 16px; }
.tfa-detail-panel > *:last-child { margin-bottom: 16px; }
.tfa-detail-banner { padding: 14px 16px; background: var(--wb-surface-2); border-bottom: 1px solid var(--wb-border-1); margin-bottom: 14px; }

.tfa-stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(115px, 1fr)); gap: 8px; }
.tfa-stat { border: 1px solid var(--wb-border-1); border-radius: var(--wb-radius-sm); padding: 9px 11px; background: var(--wb-bg); text-align: left; min-width: 0; }
.tfa-stat-btn { appearance: none; font: inherit; color: inherit; cursor: pointer; display: flex; flex-direction: column; transition: border-color 0.14s ease, background 0.14s ease; }
.tfa-stat-btn:hover, .tfa-stat-btn.is-active { border-color: var(--wb-brand); background: var(--wb-hover); }
.tfa-stat-val { font-size: 15px; font-weight: 650; margin-top: 3px; }
.tfa-stat-sub { font-size: 11px; color: var(--wb-text-2); margin-top: 2px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }

/* Overflow Chips & Scrollable List Tables (for large lists like ports/tags) */
.tfa-chips { display: flex; align-items: center; gap: 4px; flex-wrap: wrap; margin-top: 2px; }
.tfa-chip {
  display: inline-flex;
  align-items: center;
  padding: 1px 6px;
  border-radius: 5px;
  font-size: 11px;
  font-weight: 550;
  font-family: var(--wb-mono);
  background: var(--wb-surface-1);
  border: 1px solid var(--wb-border-1);
  color: var(--wb-text-1);
  white-space: nowrap;
}
.tfa-chip.is-more { background: var(--wb-brand-soft); border-color: transparent; color: var(--wb-brand); }
.tfa-filter-pill {
  appearance: none;
  border: 1px solid var(--wb-border-1);
  border-radius: 999px;
  background: transparent;
  color: var(--wb-text-2);
  font: inherit;
  font-size: 11.5px;
  font-weight: 500;
  padding: 4px 10px;
  cursor: pointer;
}
.tfa-filter-pill.is-active { border-color: var(--wb-brand); background: var(--wb-brand-soft); color: var(--wb-brand); font-weight: 600; }

.tfa-table-wrap { overflow-x: auto; -webkit-overflow-scrolling: touch; border: 1px solid var(--wb-border-1); border-radius: var(--wb-radius-md); }
.tfa-scroll-table { max-height: 360px; overflow-y: auto; }
.tfa-scroll-table thead th { position: sticky; top: 0; z-index: 1; background: var(--wb-surface-1); }
.tfa-table { width: 100%; border-collapse: collapse; font-size: 12.2px; }
.tfa-table th, .tfa-table td { text-align: left; padding: var(--wb-space-cell-y) var(--wb-space-cell-x); border-bottom: 1px solid var(--wb-border-1); }
.tfa-table th { color: var(--wb-text-2); font-weight: 550; font-size: 11.5px; white-space: nowrap; background: var(--wb-surface-2); }
.tfa-table tbody tr:hover td { background: var(--wb-hover); }
.tfa-table tbody tr.tfa-row-active td { background: var(--wb-ok-soft); }
.tfa-table tbody tr.tfa-row-selected td { background: var(--wb-brand-soft); }
.tfa-table tbody tr.tfa-row-clickable { cursor: pointer; }
.tfa-table tr:last-child td { border-bottom: 0; }

/* Grids, Forms, Buttons & Badges */
.tfa-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.tfa-grid-3 { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 10px; }
.tfa-split-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
@media (max-width: 700px) { .tfa-grid-2, .tfa-grid-3 { grid-template-columns: 1fr; } }

.tfa-field { display: flex; flex-direction: column; gap: 5px; margin-bottom: 8px; min-width: 0; }
.tfa-label { font-size: 12px; font-weight: 500; color: var(--wb-text-2); }
.tfa-input, .tfa-select, .tfa-textarea {
  width: 100%;
  box-sizing: border-box;
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-sm);
  background: var(--wb-input-bg);
  color: var(--wb-text-1);
  font: inherit;
  font-size: 12.5px;
  padding: 7px 10px;
  outline: none;
}
.tfa-input:focus, .tfa-select:focus, .tfa-textarea:focus {
  border-color: var(--wb-brand);
  box-shadow: 0 0 0 var(--wb-focus-width) var(--wb-focus-ring);
}

.tfa-btn {
  appearance: none;
  border: 1px solid var(--wb-border-2);
  border-radius: var(--wb-radius-sm);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  font: inherit;
  font-size: 12.5px;
  font-weight: 500;
  padding: 6px 12px;
  cursor: pointer;
  text-decoration: none;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  gap: 5px;
  white-space: nowrap;
}
.tfa-btn:hover:not(:disabled) { border-color: var(--wb-border-3); background: var(--wb-hover); }
.tfa-btn:focus-visible, .tfa-seg-tab:focus-visible, .tfa-subtab:focus-visible, .tfa-switch:focus-visible {
  outline: var(--wb-focus-width) solid var(--wb-focus-ring);
  outline-offset: 1px;
}
.tfa-btn:disabled { opacity: 0.48; cursor: default; }
.tfa-btn-xs { padding: 4px 10px; font-size: 12px; border-radius: var(--wb-radius-xs); }
.tfa-btn-sm { padding: 5px 11px; font-size: 12.2px; border-radius: var(--wb-radius-sm); }
.tfa-btn-lg { padding: 8px 16px; font-size: 13.5px; border-radius: var(--wb-radius-md); }
.tfa-btn-block { width: 100%; justify-content: center; }
.tfa-btn-icon { width: 30px; height: 30px; padding: 0; }
.tfa-btn-icon.tfa-btn-xs { width: 26px; height: 26px; padding: 0; }
.tfa-btn-primary { background: var(--wb-btn-primary); border-color: transparent; color: var(--wb-btn-primary-fg); }
.tfa-btn-primary:hover:not(:disabled) { background: var(--wb-btn-primary-hover); border-color: transparent; color: var(--wb-btn-primary-fg); }
.tfa-btn-danger { border-color: var(--wb-err); color: var(--wb-err); background: transparent; }
.tfa-btn-danger:hover:not(:disabled) { background: var(--wb-hover-danger); }
.tfa-btn-ghost { border-color: transparent; background: transparent; color: var(--wb-text-2); }
.tfa-btn-ghost:hover:not(:disabled) { background: var(--wb-hover); border-color: transparent; color: var(--wb-text-1); }

.tfa-badge { display: inline-flex; align-items: center; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 550; white-space: nowrap; }
.tfa-badge-ok { background: var(--wb-ok-soft); color: var(--wb-ok); }
.tfa-badge-info { background: var(--wb-brand-soft); color: var(--wb-brand); }
.tfa-badge-warn { background: var(--wb-warn-soft); color: var(--wb-warn); }
.tfa-badge-err { background: var(--wb-err-soft); color: var(--wb-err); }
.tfa-badge-purple { background: var(--wb-purple-soft); color: var(--wb-purple); }
.tfa-badge-subtle { background: var(--wb-surface-2); color: var(--wb-text-2); }

.tfa-alert { padding: 10px 13px; border-radius: var(--wb-radius-sm); font-size: 12.5px; margin-bottom: 10px; border: 1px solid transparent; }
.tfa-alert-ok { background: var(--wb-ok-soft); border-color: var(--wb-ok); }
.tfa-alert-warn { background: var(--wb-warn-soft); border-color: var(--wb-warn); }
.tfa-alert-err { background: var(--wb-err-soft); border-color: var(--wb-err); }

/* High-Contrast Dark Terminal Surface */
.tfa-term { border-radius: var(--wb-radius-md); overflow: hidden; border: 1px solid var(--wb-term-border); background: var(--wb-term-bg); color: var(--wb-term-fg); }
.tfa-term-bar { display: flex; align-items: center; justify-content: space-between; padding: 7px 11px; background: var(--wb-term-bar); border-bottom: 1px solid var(--wb-term-border); }
.tfa-term-dots { display: inline-flex; gap: 5px; }
.tfa-term-dots i { width: 8px; height: 8px; border-radius: 999px; display: inline-block; opacity: 0.75; }
.tfa-term-dots i.is-r { background: var(--wb-term-dot-r); }
.tfa-term-dots i.is-y { background: var(--wb-term-dot-y); }
.tfa-term-dots i.is-g { background: var(--wb-term-dot-g); }
.tfa-term-title { font-size: 11.5px; color: var(--wb-term-muted); font-family: var(--wb-mono); }
.tfa-term-body { margin: 0; padding: 11px 13px; font-family: var(--wb-mono); font-size: 12px; line-height: 1.58; max-height: 240px; overflow: auto; white-space: pre-wrap; word-break: break-all; color: var(--wb-term-fg); }
.tfa-term-body.is-tall { max-height: 360px; }
.tfa-term-body.is-full { max-height: calc(100vh - 280px); min-height: 360px; }
.tfa-term-empty { color: var(--wb-term-muted); text-align: center; padding: 56px 12px; }
.tfa-term-done { color: var(--wb-term-dot-g); font-weight: 600; margin-top: 10px; padding-top: 8px; border-top: 1px solid var(--wb-term-border); }

/* Frosted Modal (Desktop Center Dialog -> Mobile Bottom Sheet) */
.tfa-modal-mask { position: fixed; inset: 0; z-index: 9999; background: var(--wb-mask-bg); backdrop-filter: blur(4px); display: flex; align-items: center; justify-content: center; padding: 20px; }
.tfa-modal {
  width: min(100%, 560px);
  max-height: 88vh;
  overflow: auto;
  border-radius: var(--wb-radius-xl);
  border: 1px solid var(--wb-elevation-stroke);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  box-shadow: var(--wb-elevation);
  animation: tfa-pop 0.16s ease-out;
}
.tfa-modal.is-wide { width: min(100%, 740px); }
.tfa-modal-head { display: flex; align-items: flex-start; justify-content: space-between; gap: 12px; padding: 15px 18px; border-bottom: 1px solid var(--wb-border-1); }
.tfa-modal-body { padding: 16px 18px 18px; }
.tfa-modal-foot { display: flex; align-items: center; justify-content: flex-end; gap: 8px; margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--wb-border-1); }

/* Floating Toast */
.tfa-toast {
  position: fixed;
  right: 22px;
  bottom: 22px;
  z-index: 10001;
  padding: 10px 15px;
  border-radius: var(--wb-radius-md);
  font-size: 12.5px;
  font-weight: 500;
  display: inline-flex;
  align-items: center;
  gap: 8px;
  box-shadow: var(--wb-elevation);
  border: 1px solid var(--wb-elevation-stroke);
  background: var(--wb-surface-1);
  color: var(--wb-text-1);
  max-width: 440px;
  animation: tfa-pop 0.16s ease-out;
}

/* Mobile & Compact Viewport Refinements (<= 640px) */
@media (max-width: 640px) {
  .tfa-header-inner { padding: 9px 12px; }
  .tfa-main { padding: 12px 12px 44px; gap: 11px; }
  .tfa-root { gap: 11px; }
  .tfa-hero-card { padding: 10px 11px; gap: 3px; }
  .tfa-hero-val { font-size: 15.5px; }
  .tfa-hero-sub { font-size: 11px; }
  .tfa-topbar { flex-wrap: nowrap; gap: 8px; }
  .tfa-topbar > .tfa-btn { flex-shrink: 0; }
  .tfa-seg-tabs { flex: 1; min-width: 0; }
  .tfa-seg-tab { padding: 7px 10px; font-size: 12px; min-height: 34px; }
  .tfa-card { padding: 12px 13px; border-radius: var(--wb-radius-md); }
  .tfa-detail-banner { padding: 12px 13px; margin-bottom: 12px; }
  .tfa-detail-panel > *:not(.tfa-detail-banner) { margin-left: 12px; margin-right: 12px; }
  .tfa-detail-panel > *:last-child { margin-bottom: 12px; }
  .tfa-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 7px; }
  .tfa-stat-val { font-size: 14px; overflow-wrap: anywhere; }
  .tfa-btn { min-height: 36px; padding: 7px 12px; }
  .tfa-btn-xs { min-height: 32px; padding: 5px 10px; }
  .tfa-btn-sm { min-height: 34px; padding: 6px 11px; }
  .tfa-subtab { padding: 8px 11px; min-height: 36px; }
  .tfa-scroll-table { max-height: 300px; }
  .tfa-term-body { max-height: 200px; font-size: 11.5px; }
  .tfa-term-body.is-tall { max-height: 270px; }
  .tfa-term-body.is-full { min-height: 260px; max-height: calc(100dvh - 260px); }
  .tfa-modal-mask { align-items: flex-end; padding: 0; }
  .tfa-modal, .tfa-modal.is-wide {
    width: 100%;
    max-height: 90dvh;
    border-radius: 16px 16px 0 0;
    border-bottom: 0;
    border-left: 0;
    border-right: 0;
  }
  .tfa-modal-head { position: sticky; top: 0; z-index: 2; background: var(--wb-surface-1); padding: 13px 15px; }
  .tfa-modal-body { padding: 13px 15px calc(18px + env(safe-area-inset-bottom, 0px)); }
  .tfa-modal-foot { flex-direction: column-reverse; align-items: stretch; }
  .tfa-modal-foot > .tfa-btn { width: 100%; }
  .tfa-toast {
    left: 12px;
    right: 12px;
    bottom: calc(14px + env(safe-area-inset-bottom, 0px));
    max-width: none;
    justify-content: center;
  }
}

@media (max-width: 640px) and (pointer: coarse) {
  .tfa-input, .tfa-select, .tfa-textarea { font-size: 16px; }
}

@media (prefers-reduced-motion: reduce) {
  .tfa-dot.is-pulse,
  .tfa-modal,
  .tfa-toast {
    animation: none !important;
  }
  .tfa-hero-card,
  .tfa-switch,
  .tfa-switch-thumb,
  .tfa-seg-tab,
  .tfa-stat-btn {
    transition: none !important;
  }
}
/* @workbench-ui:end */

/* @wgq/dsh-2fa plugin extensions (strictly using --wb-* tokens) */
/* DSH mounts the panel in its 'main' slot inside a clipped flex column (.mainPanel, whose .centerCol
   ancestor is overflow:hidden) that never scrolls by itself, so the panel owns its vertical scroller.
   flex:1 + min-height:0 fills that column; in a host that scrolls itself (plugin manager config
   section, standalone preview) the height stays indefinite and this collapses to content height. */
.tfa-scroll-host {
  box-sizing: border-box;
  width: 100%;
  flex: 1 1 auto;
  min-height: 0;
  overflow-x: hidden;
  overflow-y: auto;
  -webkit-overflow-scrolling: touch;
}

.tfa-page {
  width: 100%;
  max-width: var(--wb-max-width);
  margin: 0 auto;
  padding: 16px 20px 52px;
  box-sizing: border-box;
}

.tfa-brand {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
}

.tfa-brand-icon {
  width: 34px;
  height: 34px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-brand-soft);
  color: var(--wb-brand);
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.tfa-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  line-height: 1.25;
  color: var(--wb-text-1);
}

.tfa-subtitle {
  margin: 2px 0 0;
  font-size: 12px;
  color: var(--wb-text-2);
}

.tfa-card-title {
  margin: 0;
  font-size: 14.5px;
  font-weight: 700;
  color: var(--wb-text-1);
}

.tfa-gate-card {
  max-width: 480px;
  width: 100%;
  margin: 32px auto;
}

.tfa-filter-bar {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  flex-wrap: wrap;
}

.tfa-search-wrap {
  flex: 1 1 220px;
  max-width: 320px;
}

.tfa-filter-pills {
  display: flex;
  align-items: center;
  gap: 6px;
  flex-wrap: wrap;
}

.tfa-token-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(100%, 310px), 1fr));
  gap: 12px;
}

.tfa-token-card {
  border: 1px solid var(--wb-card-border);
  border-radius: var(--wb-radius-lg);
  background: var(--wb-card-bg);
  padding: 14px 15px;
  display: flex;
  flex-direction: column;
  gap: 11px;
  min-width: 0;
  transition: border-color 0.16s ease, box-shadow 0.16s ease;
}

.tfa-token-card:hover {
  border-color: var(--wb-border-3);
  box-shadow: var(--wb-shadow-sm);
}

.tfa-token-card.is-favorite {
  border-color: var(--wb-brand);
}

.tfa-token-head {
  display: flex;
  align-items: flex-start;
  justify-content: space-between;
  gap: 10px;
  min-width: 0;
}

.tfa-token-ident {
  display: flex;
  align-items: center;
  gap: 10px;
  min-width: 0;
  flex: 1;
}

.tfa-avatar {
  width: 34px;
  height: 34px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-surface-2);
  border: 1px solid var(--wb-border-1);
  color: var(--wb-brand);
  font-weight: 700;
  font-size: 13px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  text-transform: uppercase;
}

.tfa-ident-text {
  min-width: 0;
  flex: 1;
  display: flex;
  flex-direction: column;
  gap: 1px;
}

.tfa-issuer {
  font-size: 14px;
  font-weight: 650;
  color: var(--wb-text-1);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.tfa-account {
  font-size: 12px;
  color: var(--wb-text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

.tfa-star-btn {
  appearance: none;
  border: 1px solid transparent;
  background: transparent;
  color: var(--wb-text-3);
  width: 28px;
  height: 28px;
  border-radius: var(--wb-radius-xs);
  cursor: pointer;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.tfa-star-btn:hover {
  background: var(--wb-hover);
  color: var(--wb-warn);
}

.tfa-star-btn.is-active {
  color: var(--wb-warn);
}

.tfa-code-box {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  padding: 10px 12px;
  border-radius: var(--wb-radius-md);
  background: var(--wb-bg);
  border: 1px solid var(--wb-border-1);
}

.tfa-code-btn {
  appearance: none;
  border: 0;
  background: transparent;
  padding: 0;
  margin: 0;
  cursor: pointer;
  text-align: left;
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}

.tfa-code-value {
  font-family: var(--wb-mono);
  font-variant-numeric: tabular-nums;
  font-size: 26px;
  font-weight: 700;
  letter-spacing: 0.08em;
  line-height: 1.15;
  color: var(--wb-text-1);
  transition: color 0.16s ease, filter 0.16s ease;
}

.tfa-code-value.is-warn {
  color: var(--wb-warn);
}

.tfa-code-value.is-err {
  color: var(--wb-err);
}

.tfa-code-value.is-blurred {
  filter: blur(7px);
  user-select: none;
}

.tfa-code-btn:hover .tfa-code-value.is-blurred {
  filter: blur(0);
}

.tfa-next-code {
  font-size: 11px;
  color: var(--wb-text-3);
  font-family: var(--wb-mono);
  font-variant-numeric: tabular-nums;
}

.tfa-ring-wrap {
  position: relative;
  width: 40px;
  height: 40px;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
}

.tfa-ring-svg {
  width: 40px;
  height: 40px;
  transform: rotate(-90deg);
}

.tfa-ring-track {
  fill: none;
  stroke: var(--wb-border-1);
  stroke-width: 3.2;
}

.tfa-ring-fill {
  fill: none;
  stroke: var(--wb-brand);
  stroke-width: 3.2;
  stroke-linecap: round;
  transition: stroke-dashoffset 0.25s linear, stroke 0.2s ease;
}

.tfa-ring-fill.is-warn {
  stroke: var(--wb-warn);
}

.tfa-ring-fill.is-err {
  stroke: var(--wb-err);
}

.tfa-ring-sec {
  position: absolute;
  font-family: var(--wb-mono);
  font-size: 11px;
  font-weight: 650;
  color: var(--wb-text-2);
}

.tfa-token-meta {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  flex-wrap: wrap;
}

.tfa-token-ops {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  flex-wrap: wrap;
  padding-top: 8px;
  border-top: 1px solid var(--wb-border-1);
}

.tfa-empty {
  text-align: center;
  padding: 32px 18px;
  border: 1px dashed var(--wb-border-2);
  border-radius: var(--wb-radius-lg);
  color: var(--wb-text-2);
  background: var(--wb-surface-1);
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: 10px;
}

.tfa-field-full {
  grid-column: 1 / -1;
}

.tfa-input-row {
  display: flex;
  align-items: center;
  gap: 8px;
}

.tfa-check-row {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  font-size: 12.5px;
  color: var(--wb-text-2);
  cursor: pointer;
}

.tfa-setting-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 14px;
  padding: 11px 0;
  border-bottom: 1px solid var(--wb-border-1);
}

.tfa-setting-row:last-child {
  border-bottom: 0;
}

.tfa-setting-info {
  display: flex;
  flex-direction: column;
  gap: 2px;
  min-width: 0;
  flex: 1;
}

.tfa-recovery-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 8px;
}

.tfa-recovery-item {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 8px 10px;
  border: 1px solid var(--wb-border-1);
  border-radius: var(--wb-radius-sm);
  background: var(--wb-bg);
}

.tfa-recovery-item.is-used {
  opacity: 0.56;
  text-decoration: line-through;
}

.tfa-code-pre {
  margin: 0;
  padding: 10px 12px;
  border-radius: var(--wb-radius-sm);
  border: 1px solid var(--wb-border-1);
  background: var(--wb-bg);
  font-family: var(--wb-mono);
  font-size: 12px;
  word-break: break-all;
  white-space: pre-wrap;
  color: var(--wb-text-1);
}

.tfa-select-sm {
  width: auto;
  min-width: 120px;
}

.tfa-num-input {
  width: 96px;
}

.tfa-qr-drop {
  border: 1.5px dashed var(--wb-border-2);
  border-radius: var(--wb-radius-md);
  background: var(--wb-bg);
  padding: 12px 14px;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
  transition: border-color 0.16s ease, background 0.16s ease;
}

.tfa-qr-drop:hover,
.tfa-qr-drop.is-dragover {
  border-color: var(--wb-brand);
  background: var(--wb-brand-soft);
}

.tfa-qr-drop-info {
  display: flex;
  flex-direction: column;
  gap: 3px;
  min-width: 0;
  flex: 1 1 220px;
}

.tfa-file-hidden {
  display: none;
}

@media (max-width: 640px) {
  .tfa-page {
    padding: 12px 12px 44px;
  }
  .tfa-search-wrap {
    max-width: 100%;
    flex: 1 1 100%;
  }
  .tfa-code-value {
    font-size: 22px;
  }
  .tfa-recovery-grid {
    grid-template-columns: 1fr;
  }
  .tfa-input-row {
    flex-wrap: wrap;
  }
}
`;

    function ensureStyle() {
      if (typeof document === 'undefined') return;
      if (document.getElementById(STYLE_ID)) return;
      const el = document.createElement('style');
      el.id = STYLE_ID;
      el.textContent = CSS;
      document.head.appendChild(el);
    }

    async function apiFetch(subPath, opts = {}) {
      const res = await fetch(`${API_BASE}${subPath}`, {
        credentials: 'same-origin',
        headers: {
          'content-type': 'application/json',
          ...(opts.headers || {}),
        },
        ...opts,
      });
      const data = await res.json().catch(() => ({ ok: false, error: `HTTP ${res.status}` }));
      if (!res.ok || data.ok === false) {
        const err = new Error(data.error || `请求失败 (${res.status})`);
        err.code = data.code || '';
        err.status = res.status;
        throw err;
      }
      return data;
    }

    async function copyToClipboard(text) {
      const val = String(text || '');
      if (!val) return false;
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(val);
          return true;
        }
      } catch {
        // fall through to textarea fallback
      }
      try {
        const ta = document.createElement('textarea');
        ta.value = val;
        ta.setAttribute('readonly', '');
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand('copy');
        document.body.removeChild(ta);
        return ok;
      } catch {
        return false;
      }
    }

    function formatOtpCode(code, type) {
      const clean = String(code || '').trim();
      if (!clean) return '------';
      if (type === 'steam') return clean;
      if (clean.length === 6) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
      if (clean.length === 8) return `${clean.slice(0, 4)} ${clean.slice(4)}`;
      if (clean.length === 7) return `${clean.slice(0, 3)} ${clean.slice(3)}`;
      return clean;
    }

    function initialsOf(issuer, account) {
      const text = String(issuer || account || '2F').trim();
      if (!text) return '2F';
      const ascii = text.replace(/[^A-Za-z0-9]/g, '');
      if (ascii.length >= 2) return ascii.slice(0, 2).toUpperCase();
      return [...text].slice(0, 2).join('').toUpperCase();
    }

    function formatTime(iso) {
      if (!iso) return '-';
      try {
        return new Date(iso).toLocaleString();
      } catch {
        return String(iso);
      }
    }

    function ShieldKeySvg({ size = 18 }) {
      return h(
        'svg',
        { width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', strokeWidth: 2, strokeLinecap: 'round', strokeLinejoin: 'round' },
        h('circle', { cx: 12, cy: 12, r: 9, strokeDasharray: '44 12' }),
        h('rect', { x: 8, y: 11, width: 8, height: 6, rx: 1.5 }),
        h('path', { d: 'M10 11V9a2 2 0 0 1 4 0v2' }),
      );
    }

    function StarSvg({ filled, size = 15 }) {
      return h(
        'svg',
        {
          width: size,
          height: size,
          viewBox: '0 0 24 24',
          fill: filled ? 'currentColor' : 'none',
          stroke: 'currentColor',
          strokeWidth: 2,
          strokeLinecap: 'round',
          strokeLinejoin: 'round',
        },
        h('polygon', { points: '12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2' }),
      );
    }

    function SidebarIcon() {
      return h(ShieldKeySvg, { size: 17 });
    }

    function DetailBadge({ subject } = {}) {
      if (subject && (subject.kind !== 'bundle' || subject.pkg?.name !== PKG_NAME)) return null;
      return h('span', { className: 'tfa-badge tfa-badge-info' }, 'TOTP/HOTP/Steam · AES-256-GCM');
    }

    /**
     * Root of every panel view: the panel's own scroll host (.tfa-scroll-host) wrapping the centred
     * page column, so the page keeps its max-width centring while the scrollbar stays at the panel edge.
     */
    function ScrollPage({ className, children }) {
      return h('div', { className: 'tfa-scroll-host' }, h('div', { className }, children));
    }

    function Switch({ checked, onChange, disabled, label }) {
      return h(
        'button',
        {
          type: 'button',
          role: 'switch',
          'aria-checked': String(Boolean(checked)),
          'aria-label': label || '切换开关',
          disabled: Boolean(disabled),
          className: `tfa-switch${checked ? ' is-on' : ''}`,
          onClick: () => !disabled && onChange(!checked),
        },
        h('span', { className: 'tfa-switch-thumb' }),
      );
    }

    function CountdownRing({ remaining, period }) {
      const p = Math.max(1, Number(period) || 30);
      const rem = Math.max(0, Math.min(p, Number(remaining) || 0));
      const r = 16;
      const circumference = 2 * Math.PI * r;
      const ratio = rem / p;
      const offset = circumference * (1 - ratio);
      const toneClass = rem <= 3 ? ' is-err' : rem <= 7 ? ' is-warn' : '';

      return h(
        'div',
        { className: 'tfa-ring-wrap', title: `剩余 ${rem} 秒刷新` },
        h(
          'svg',
          { className: 'tfa-ring-svg', viewBox: '0 0 40 40' },
          h('circle', { className: 'tfa-ring-track', cx: 20, cy: 20, r }),
          h('circle', {
            className: `tfa-ring-fill${toneClass}`,
            cx: 20,
            cy: 20,
            r,
            strokeDasharray: circumference.toFixed(2),
            strokeDashoffset: offset.toFixed(2),
          }),
        ),
        h('span', { className: 'tfa-ring-sec' }, `${rem}s`),
      );
    }

    function emptyEntryForm(item = null) {
      if (!item) {
        return {
          id: '',
          uri: '',
          issuer: '',
          account: '',
          secret: '',
          type: 'totp',
          algorithm: 'SHA1',
          digits: '6',
          period: '30',
          counter: '0',
          group: '云服务',
          tags: '',
          allowedConsumers: '',
          recoveryCodesText: '',
          clearRecoveryCodes: false,
          note: '',
          favorite: false,
        };
      }
      return {
        id: item.id,
        uri: '',
        issuer: item.issuer || '',
        account: item.account || '',
        secret: '',
        type: item.type || 'totp',
        algorithm: item.algorithm || 'SHA1',
        digits: String(item.digits || (item.type === 'steam' ? 5 : 6)),
        period: String(item.period || 30),
        counter: String(item.counter ?? 0),
        group: item.group || '其他',
        tags: (item.tags || []).join(', '),
        allowedConsumers: (item.allowedConsumers || []).join(', '),
        recoveryCodesText: '',
        clearRecoveryCodes: false,
        note: item.note || '',
        favorite: Boolean(item.favorite),
        recoverySummary: item.recoverySummary || { total: 0, remaining: 0 },
      };
    }

    function parseClientOtpAuthUri(raw) {
      const text = String(raw || '').trim();
      if (!text.toLowerCase().startsWith('otpauth://')) return null;
      try {
        const u = new URL(text);
        const hostType = u.hostname.toLowerCase();
        if (hostType !== 'totp' && hostType !== 'hotp') return null;
        const label = decodeURIComponent(u.pathname.replace(/^\/+/, ''));
        let labelIssuer = '';
        let account = label;
        const colon = label.indexOf(':');
        if (colon >= 0) {
          labelIssuer = label.slice(0, colon).trim();
          account = label.slice(colon + 1).trim();
        }
        const issuer = (u.searchParams.get('issuer') || '').trim() || labelIssuer || account;
        const isSteam = u.searchParams.get('encoder')?.toLowerCase() === 'steam' || issuer.toLowerCase() === 'steam';
        return {
          type: isSteam ? 'steam' : hostType,
          issuer,
          account: account || issuer,
          secret: (u.searchParams.get('secret') || '').trim(),
          algorithm: (u.searchParams.get('algorithm') || 'SHA1').toUpperCase(),
          digits: String(u.searchParams.get('digits') || (isSteam ? 5 : 6)),
          period: String(u.searchParams.get('period') || 30),
          counter: String(u.searchParams.get('counter') || 0),
        };
      } catch {
        return null;
      }
    }

    function uint8ToBase64(bytes) {
      let binary = '';
      const chunk = 0x4000;
      for (let i = 0; i < bytes.length; i += chunk) {
        const sub = bytes.subarray(i, Math.min(i + chunk, bytes.length));
        binary += String.fromCharCode.apply(null, sub);
      }
      return btoa(binary);
    }

    function loadImageElementFromFile(file) {
      return new Promise((resolve, reject) => {
        const url = URL.createObjectURL(file);
        const img = new Image();
        img.onload = () => {
          URL.revokeObjectURL(url);
          resolve(img);
        };
        img.onerror = () => {
          URL.revokeObjectURL(url);
          reject(new Error('无法读取该图片文件，请确认是有效的 PNG/JPG/WebP 图片'));
        };
        img.src = url;
      });
    }

    function extractLumaPayload(img, maxDim, centerCropRatio = 1) {
      const natW = img.naturalWidth || img.width;
      const natH = img.naturalHeight || img.height;
      const cropW = centerCropRatio < 1 ? Math.max(16, Math.round(natW * centerCropRatio)) : natW;
      const cropH = centerCropRatio < 1 ? Math.max(16, Math.round(natH * centerCropRatio)) : natH;
      const sx = Math.floor((natW - cropW) / 2);
      const sy = Math.floor((natH - cropH) / 2);

      const scale = Math.min(1, maxDim / Math.max(cropW, cropH));
      const drawW = Math.max(16, Math.round(cropW * scale));
      const drawH = Math.max(16, Math.round(cropH * scale));
      // Add a 12px white quiet-zone border so zero-margin QR screenshots decode reliably
      const pad = 12;
      const w = drawW + pad * 2;
      const h = drawH + pad * 2;

      const canvas = document.createElement('canvas');
      canvas.width = w;
      canvas.height = h;
      const ctx2d = canvas.getContext('2d', { willReadFrequently: true });
      if (!ctx2d) throw new Error('浏览器不支持 Canvas 图像解析');

      // Fill solid white behind transparent QR PNGs & quiet-zone padding
      ctx2d.fillStyle = 'white';
      ctx2d.fillRect(0, 0, w, h);
      ctx2d.drawImage(img, sx, sy, cropW, cropH, pad, pad, drawW, drawH);

      const imgData = ctx2d.getImageData(0, 0, w, h).data;
      const pixelCount = w * h;
      const luma = new Uint8Array(pixelCount);
      for (let i = 0; i < pixelCount; i += 1) {
        const base = i * 4;
        luma[i] = (imgData[base] * 77 + imgData[base + 1] * 150 + imgData[base + 2] * 29) >> 8;
      }
      return { width: w, height: h, lumaBase64: uint8ToBase64(luma) };
    }

    async function tryBrowserBarcodeDetector(img) {
      if (typeof window === 'undefined' || typeof window.BarcodeDetector !== 'function') return null;
      try {
        if (typeof window.BarcodeDetector.getSupportedFormats === 'function') {
          const formats = await window.BarcodeDetector.getSupportedFormats();
          if (!Array.isArray(formats) || !formats.includes('qr_code')) return null;
        }
        const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
        const results = await detector.detect(img);
        for (const item of results || []) {
          const raw = String(item?.rawValue || '').trim();
          if (raw.toLowerCase().startsWith('otpauth://') || raw.toLowerCase().startsWith('otpauth-migration://')) {
            return raw;
          }
        }
      } catch {
        // Fall back seamlessly to server jsQR decoder
      }
      return null;
    }

    async function decodeQrImageFile(file) {
      const img = await loadImageElementFromFile(file);

      // 1. Fast native browser path when supported
      const nativeRaw = await tryBrowserBarcodeDetector(img);
      if (nativeRaw) {
        const previewData = await apiFetch('/import/parse', {
          method: 'POST',
          body: JSON.stringify({ text: nativeRaw }),
        });
        const singleParsed = parseClientOtpAuthUri(nativeRaw);
        return {
          rawText: nativeRaw,
          count: previewData.preview?.summary?.totalParsed || (singleParsed ? 1 : 0),
          entries: singleParsed ? [singleParsed] : [],
          preview: previewData.preview || null,
        };
      }

      // 2. Universal cross-platform path via Canvas grayscale -> POST /2fa/api/qr/decode (vendored jsQR)
      const natMax = Math.max(img.naturalWidth || img.width, img.naturalHeight || img.height);
      const attempts = [
        { maxDim: 1400, crop: 1 },
      ];
      if (natMax > 800) {
        attempts.push({ maxDim: 760, crop: 1 });
      }
      if (natMax > 500) {
        attempts.push({ maxDim: 1000, crop: 0.72 });
      }

      let lastErr = null;
      for (const att of attempts) {
        const payload = extractLumaPayload(img, att.maxDim, att.crop);
        try {
          return await apiFetch('/qr/decode', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
        } catch (err) {
          lastErr = err;
          if (err.code !== 'TFA_QR_NOT_FOUND') {
            throw err;
          }
        }
      }
      throw lastErr || new Error('未在图片中识别到有效二维码');
    }

    function TwoFactorWorkbenchPanel() {
      useEffect(() => {
        ensureStyle();
      }, []);

      const [loading, setLoading] = useState(true);
      const [busy, setBusy] = useState(false);
      const [tab, setTab] = useState('codes');
      const [overview, setOverview] = useState(null);
      const [clockOffsetMs, setClockOffsetMs] = useState(0);
      const [nowMs, setNowMs] = useState(() => Date.now());
      const [search, setSearch] = useState('');
      const [activeGroup, setActiveGroup] = useState('ALL');
      const [blurCodes, setBlurCodes] = useState(false);
      const [copiedId, setCopiedId] = useState('');
      const [toast, setToast] = useState(null);

      // Unlock state
      const [unlockPassphrase, setUnlockPassphrase] = useState('');

      // Modals
      const [entryModal, setEntryModal] = useState(null);
      const [inspectModal, setInspectModal] = useState(null); // { entry, revealed, verifyInput, verifyResult, loading }
      const [confirmDelete, setConfirmDelete] = useState(null);
      const [confirmForcePush, setConfirmForcePush] = useState(false);

      // Import & Backup state
      const [importText, setImportText] = useState('');
      const [importGroup, setImportGroup] = useState('其他');
      const [importSkipDup, setImportSkipDup] = useState(true);
      const [importPreview, setImportPreview] = useState(null);
      const [qrDecoding, setQrDecoding] = useState(false);
      const [modalDragOver, setModalDragOver] = useState(false);
      const [importDragOver, setImportDragOver] = useState(false);
      const [exportPassphrase, setExportPassphrase] = useState('');
      const [importBackupJson, setImportBackupJson] = useState('');
      const [importBackupPassphrase, setImportBackupPassphrase] = useState('');

      const modalQrInputRef = useRef(null);
      const importQrInputRef = useRef(null);

      // Passphrase config state
      const [curPass, setCurPass] = useState('');
      const [newPass, setNewPass] = useState('');
      const [confirmPass, setConfirmPass] = useState('');

      // Cloud sync (wgq-auth shard) + optional secondary passphrase state
      const [cloudBusy, setCloudBusy] = useState(false);
      const [remoteUnlockPass, setRemoteUnlockPass] = useState('');
      const [remoteUnlockRemember, setRemoteUnlockRemember] = useState(true);
      const [secCurPass, setSecCurPass] = useState('');
      const [secNewPass, setSecNewPass] = useState('');
      const [secConfirmPass, setSecConfirmPass] = useState('');
      const [secRemember, setSecRemember] = useState(true);

      const refreshingCodesRef = useRef(false);
      const toastTimerRef = useRef(null);
      const blurInitializedRef = useRef(false);
      const autoPullAttemptedRef = useRef(false);

      const showToast = useCallback((text, type = 'ok') => {
        if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
        setToast({ text, type });
        toastTimerRef.current = setTimeout(() => setToast(null), 3200);
      }, []);

      const applyOverview = useCallback((data) => {
        setOverview(data);
        if (typeof data?.serverTimeMs === 'number') {
          setClockOffsetMs(data.serverTimeMs - Date.now());
        }
        if (!blurInitializedRef.current && data?.status?.policy) {
          blurInitializedRef.current = true;
          setBlurCodes(Boolean(data.status.policy.blurCodesByDefault));
        }
      }, []);

      const loadOverview = useCallback(async ({ silent = false } = {}) => {
        if (!silent) setLoading(true);
        try {
          const data = await apiFetch('/overview');
          applyOverview(data);
        } catch (err) {
          showToast(err.message || '加载 2FA 保险库失败', 'err');
        } finally {
          if (!silent) setLoading(false);
        }
      }, [applyOverview, showToast]);

      const refreshCodes = useCallback(async () => {
        if (refreshingCodesRef.current) return;
        refreshingCodesRef.current = true;
        try {
          const data = await apiFetch('/codes');
          if (typeof data?.serverTimeMs === 'number') {
            setClockOffsetMs(data.serverTimeMs - Date.now());
          }
          if (!data.unlocked) {
            await loadOverview({ silent: true });
            return;
          }
          setOverview((prev) => {
            if (!prev || !Array.isArray(prev.entries)) return prev;
            return {
              ...prev,
              serverTimeMs: data.serverTimeMs,
              entries: prev.entries.map((item) => (
                data.codes[item.id] ? { ...item, otp: data.codes[item.id] } : item
              )),
            };
          });
        } catch {
          // keep current view; next user interaction or cycle will retry
        } finally {
          refreshingCodesRef.current = false;
        }
      }, [loadOverview]);

      useEffect(() => {
        void loadOverview();
      }, [loadOverview]);

      // Automatically pull newer remote dsh-2fa.enc.json shard once on panel open when wgq-auth is ready
      useEffect(() => {
        if (autoPullAttemptedRef.current) return;
        const cs = overview?.cloudSync;
        if (!overview?.status?.unlocked || !cs?.enabled || !cs?.autoPullOnOpen || !cs?.authChannel?.ready) return;
        autoPullAttemptedRef.current = true;
        void apiFetch('/cloud/sync', {
          method: 'POST',
          body: JSON.stringify({ mode: 'pull-if-newer' }),
        })
          .then((data) => {
            applyOverview(data);
            if (data.syncResult?.needsSecondaryPassphrase) {
              showToast('检测到远端双层加密 2FA 分片，请输入 2FA 独立二次口令恢复', 'err');
            } else if (data.syncResult?.direction === 'pull' || data.syncResult?.direction === 'merged-push') {
              showToast(`已从凭据中心自动恢复 ${data.entries?.length ?? 0} 条 2FA 令牌`);
            }
          })
          .catch(() => {
            // keep silent on background open-pull errors; status panel displays detail
          });
      }, [overview, applyOverview, showToast]);

      // Tick every 250ms for smooth countdown & automatic period rollover refresh
      useEffect(() => {
        const timer = setInterval(() => {
          setNowMs(Date.now());
        }, 250);
        return () => clearInterval(timer);
      }, []);

      const effectiveNowMs = nowMs + clockOffsetMs;

      useEffect(() => {
        if (!overview?.status?.unlocked || !Array.isArray(overview.entries)) return;
        const needsRefresh = overview.entries.some(
          (item) => item.type !== 'hotp' && item.otp?.validUntilMs && effectiveNowMs >= item.otp.validUntilMs,
        );
        if (needsRefresh) {
          void refreshCodes();
        }
      }, [effectiveNowMs, overview, refreshCodes]);

      const status = overview?.status || {
        state: 'locked',
        unlocked: false,
        protectionMode: 'local-seal',
        counts: { total: 0, favorites: 0, withRecovery: 0, totp: 0, hotp: 0, steam: 0 },
        policy: { autoLockMinutes: 0, allowAgentGenerate: false, showNextCode: true, blurCodesByDefault: false },
      };
      const policy = status.policy || {};
      const cloudSync = overview?.cloudSync || {
        enabled: true,
        autoSyncOnWrite: true,
        autoPullOnOpen: true,
        encryptionMode: 'auth-shared',
        shardFile: 'dsh-2fa.enc.json',
        needsSecondaryPassphrase: false,
        authChannel: { available: false, compatible: false, ready: false, repoUrl: '' },
      };
      const authCh = cloudSync.authChannel || {};
      const entries = overview?.entries || [];
      const audit = overview?.audit || [];

      const filteredEntries = useMemo(() => {
        const q = search.trim().toLowerCase();
        return entries.filter((item) => {
          if (activeGroup === 'FAV' && !item.favorite) return false;
          if (activeGroup !== 'ALL' && activeGroup !== 'FAV' && item.group !== activeGroup) return false;
          if (!q) return true;
          const hay = [item.issuer, item.account, item.group, item.note, ...(item.tags || [])]
            .join(' ')
            .toLowerCase();
          return hay.includes(q);
        });
      }, [entries, search, activeGroup]);

      const handleCopyCode = async (item) => {
        const code = item?.otp?.code;
        if (!code) return;
        const ok = await copyToClipboard(code);
        if (ok) {
          setCopiedId(item.id);
          showToast(`已复制 ${item.issuer} 验证码`);
          setTimeout(() => setCopiedId((prev) => (prev === item.id ? '' : prev)), 1600);
        } else {
          showToast('剪贴板复制失败，请手动选中复制', 'err');
        }
      };

      const handleUnlock = async (e) => {
        if (e) e.preventDefault();
        setBusy(true);
        try {
          const data = await apiFetch('/vault/unlock', {
            method: 'POST',
            body: JSON.stringify({ passphrase: unlockPassphrase }),
          });
          setUnlockPassphrase('');
          applyOverview(data);
          showToast('2FA 保险库已解锁');
        } catch (err) {
          showToast(err.message || '解锁失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleLock = async () => {
        setBusy(true);
        try {
          await apiFetch('/vault/lock', { method: 'POST', body: '{}' });
          await loadOverview({ silent: true });
          showToast('2FA 保险库已锁定并清除内存密钥');
        } catch (err) {
          showToast(err.message || '锁定失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleSaveEntry = async (e) => {
        e.preventDefault();
        if (!entryModal) return;
        setBusy(true);
        try {
          const payload = {
            uri: entryModal.uri.trim() || undefined,
            issuer: entryModal.issuer.trim(),
            account: entryModal.account.trim(),
            secret: entryModal.secret.trim() || undefined,
            type: entryModal.type,
            algorithm: entryModal.algorithm,
            digits: Number(entryModal.digits),
            period: Number(entryModal.period),
            counter: Number(entryModal.counter),
            group: entryModal.group.trim() || '其他',
            tags: entryModal.tags,
            allowedConsumers: entryModal.allowedConsumers,
            note: entryModal.note,
            favorite: Boolean(entryModal.favorite),
          };
          if (entryModal.clearRecoveryCodes) {
            payload.clearRecoveryCodes = true;
          } else if (entryModal.recoveryCodesText.trim()) {
            payload.recoveryCodes = entryModal.recoveryCodesText;
          }

          const isEdit = Boolean(entryModal.id);
          const data = await apiFetch(isEdit ? `/entries/${encodeURIComponent(entryModal.id)}` : '/entries', {
            method: isEdit ? 'PUT' : 'POST',
            body: JSON.stringify(payload),
          });
          applyOverview(data);
          setEntryModal(null);
          showToast(isEdit ? '已更新 2FA 令牌' : '已添加 2FA 令牌');
        } catch (err) {
          showToast(err.message || '保存失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleDeleteEntry = async (item) => {
        setBusy(true);
        try {
          const data = await apiFetch(`/entries/${encodeURIComponent(item.id)}`, { method: 'DELETE' });
          applyOverview(data);
          setConfirmDelete(null);
          showToast(`已删除 ${item.issuer}`);
        } catch (err) {
          showToast(err.message || '删除失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleToggleFavorite = async (item) => {
        try {
          const data = await apiFetch(`/entries/${encodeURIComponent(item.id)}/favorite`, {
            method: 'POST',
            body: '{}',
          });
          applyOverview(data);
        } catch (err) {
          showToast(err.message || '更新置顶状态失败', 'err');
        }
      };

      const handleHotpNext = async (item) => {
        try {
          const data = await apiFetch(`/entries/${encodeURIComponent(item.id)}/hotp-next`, {
            method: 'POST',
            body: '{}',
          });
          applyOverview(data);
          showToast(`已生成 ${item.issuer} 下一个 HOTP 验证码`);
        } catch (err) {
          showToast(err.message || '递增 HOTP 失败', 'err');
        }
      };

      const openInspectModal = async (entry, mode = 'verify') => {
        setInspectModal({
          entry,
          mode, // 'verify' | 'recovery' | 'reveal'
          revealed: null,
          verifyInput: '',
          verifyResult: null,
          loading: mode !== 'verify',
        });
        if (mode !== 'verify') {
          try {
            const data = await apiFetch(`/entries/${encodeURIComponent(entry.id)}/reveal`, {
              method: 'POST',
              body: JSON.stringify({ reason: mode === 'recovery' ? 'ui-recovery-codes' : 'ui-migration-uri' }),
            });
            setInspectModal((prev) => (prev ? { ...prev, revealed: data.revealed, loading: false } : null));
          } catch (err) {
            showToast(err.message || '读取敏感详情失败', 'err');
            setInspectModal(null);
          }
        }
      };

      const handleVerifySubmit = async (e) => {
        e.preventDefault();
        if (!inspectModal?.entry) return;
        try {
          const data = await apiFetch(`/entries/${encodeURIComponent(inspectModal.entry.id)}/verify`, {
            method: 'POST',
            body: JSON.stringify({ code: inspectModal.verifyInput }),
          });
          setInspectModal((prev) => (prev ? { ...prev, verifyResult: data } : null));
        } catch (err) {
          showToast(err.message || '校验失败', 'err');
        }
      };

      const handleToggleRecovery = async (entryId, codeId) => {
        try {
          const data = await apiFetch(`/entries/${encodeURIComponent(entryId)}/recovery-toggle`, {
            method: 'POST',
            body: JSON.stringify({ codeId }),
          });
          applyOverview(data);
          setInspectModal((prev) => (
            prev && prev.revealed
              ? { ...prev, revealed: { ...prev.revealed, recoveryCodes: data.recoveryCodes } }
              : prev
          ));
        } catch (err) {
          showToast(err.message || '切换恢复码状态失败', 'err');
        }
      };

      const handleParseImport = useCallback(async (overrideText) => {
        const textToUse = typeof overrideText === 'string' ? overrideText : importText;
        if (!textToUse.trim()) {
          showToast('请先上传二维码图片或粘贴 otpauth:// 链接', 'err');
          return;
        }
        setBusy(true);
        try {
          const data = await apiFetch('/import/parse', {
            method: 'POST',
            body: JSON.stringify({ text: textToUse }),
          });
          setImportPreview(data.preview);
          showToast(`解析完成：共识别 ${data.preview.summary.totalParsed} 条令牌`);
        } catch (err) {
          showToast(err.message || '解析失败', 'err');
        } finally {
          setBusy(false);
        }
      }, [importText, showToast]);

      const handleModalQrFiles = useCallback(async (fileList) => {
        const files = Array.from(fileList || []).filter((f) => f && f.type.startsWith('image/'));
        if (files.length === 0) return;
        setQrDecoding(true);
        try {
          const res = await decodeQrImageFile(files[0]);
          const rawText = String(res.rawText || '').trim();
          const parsedCount = Number(res.count || 0);

          const first = (Array.isArray(res.entries) && res.entries[0]) || parseClientOtpAuthUri(rawText);
          if (rawText.toLowerCase().startsWith('otpauth-migration://') && (parsedCount > 1 || !first || !first.secret)) {
            setEntryModal(null);
            setTab('import');
            setImportText(rawText);
            if (res.preview) {
              setImportPreview(res.preview);
            } else {
              void handleParseImport(rawText);
            }
            showToast(`识别到 Google 迁移二维码（含 ${parsedCount || 1} 条令牌），已切换至批量导入页`);
            return;
          }

          if (!first) {
            throw new Error('二维码解析结果缺少 2FA 参数');
          }
          setEntryModal((m) => (
            m
              ? {
                  ...m,
                  uri: rawText.toLowerCase().startsWith('otpauth://') ? rawText : '',
                  issuer: first.issuer || m.issuer,
                  account: first.account || m.account,
                  secret: first.secret || m.secret,
                  type: first.type || m.type,
                  algorithm: first.algorithm || m.algorithm,
                  digits: String(first.digits || m.digits),
                  period: String(first.period || m.period),
                  counter: String(first.counter ?? m.counter),
                }
              : m
          ));
          showToast(`已从二维码自动填充：${first.issuer || first.account}`);
        } catch (err) {
          showToast(err.message || '识别二维码失败', 'err');
        } finally {
          setQrDecoding(false);
          if (modalQrInputRef.current) modalQrInputRef.current.value = '';
        }
      }, [handleParseImport, showToast]);

      const handleImportQrFiles = useCallback(async (fileList) => {
        const files = Array.from(fileList || []).filter((f) => f && f.type.startsWith('image/'));
        if (files.length === 0) return;
        setQrDecoding(true);
        const decodedLines = [];
        const failedNames = [];
        try {
          for (const file of files) {
            try {
              const res = await decodeQrImageFile(file);
              if (res?.rawText) decodedLines.push(res.rawText.trim());
            } catch (err) {
              failedNames.push(`${file.name || '截图'}(${err.message || '识别失败'})`);
            }
          }

          if (decodedLines.length > 0) {
            const nextText = [importText.trim(), ...decodedLines].filter(Boolean).join('\n');
            setImportText(nextText);
            await handleParseImport(nextText);
          }
          if (failedNames.length > 0) {
            showToast(`部分图片未识别：${failedNames.slice(0, 2).join('；')}`, 'err');
          }
        } finally {
          setQrDecoding(false);
          if (importQrInputRef.current) importQrInputRef.current.value = '';
        }
      }, [importText, handleParseImport, showToast]);

      // Support Ctrl+V / Cmd+V pasting QR code screenshots directly when Add Modal or Import tab is active
      useEffect(() => {
        if (!status.unlocked) return undefined;
        if (!entryModal && tab !== 'import') return undefined;
        const onPaste = (e) => {
          const items = e.clipboardData?.items;
          if (!items) return;
          const imageFiles = [];
          for (let i = 0; i < items.length; i += 1) {
            if (items[i].type && items[i].type.startsWith('image/')) {
              const f = items[i].getAsFile();
              if (f) imageFiles.push(f);
            }
          }
          if (imageFiles.length === 0) return;
          e.preventDefault();
          if (entryModal) {
            void handleModalQrFiles(imageFiles);
          } else if (tab === 'import') {
            void handleImportQrFiles(imageFiles);
          }
        };
        window.addEventListener('paste', onPaste);
        return () => window.removeEventListener('paste', onPaste);
      }, [status.unlocked, entryModal, tab, handleModalQrFiles, handleImportQrFiles]);

      const handleCommitImport = async () => {
        setBusy(true);
        try {
          const data = await apiFetch('/import/commit', {
            method: 'POST',
            body: JSON.stringify({
              text: importText,
              group: importGroup,
              skipDuplicates: importSkipDup,
            }),
          });
          applyOverview(data);
          setImportPreview(null);
          setImportText('');
          const r = data.importResult;
          showToast(`导入完成：新增 ${r.added} 条，更新 ${r.updated} 条，跳过 ${r.skipped} 条`);
          setTab('codes');
        } catch (err) {
          showToast(err.message || '批量导入失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleGenerateBackupPass = async () => {
        try {
          const data = await apiFetch('/passphrase/generate', { method: 'POST', body: '{}' });
          setExportPassphrase(data.passphrase);
          await copyToClipboard(data.passphrase);
          showToast('已生成强加密口令并复制到剪贴板');
        } catch (err) {
          showToast(err.message || '生成口令失败', 'err');
        }
      };

      const handleExportBackup = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const data = await apiFetch('/backup/export', {
            method: 'POST',
            body: JSON.stringify({ passphrase: exportPassphrase }),
          });
          const blob = new Blob([JSON.stringify(data.backup.envelope, null, 2)], { type: 'application/json' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = data.backup.filename;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
          showToast(`已导出 ${data.backup.count} 条令牌的加密备份`);
          await loadOverview({ silent: true });
        } catch (err) {
          showToast(err.message || '导出加密备份失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleBackupFileSelected = (e) => {
        const file = e.target.files?.[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = () => {
          setImportBackupJson(String(reader.result || ''));
          showToast(`已读取备份文件：${file.name}`);
        };
        reader.readAsText(file, 'utf8');
      };

      const handleImportBackup = async (e) => {
        e.preventDefault();
        setBusy(true);
        try {
          const data = await apiFetch('/backup/import', {
            method: 'POST',
            body: JSON.stringify({
              backup: importBackupJson,
              passphrase: importBackupPassphrase,
              skipDuplicates: importSkipDup,
            }),
          });
          applyOverview(data);
          setImportBackupJson('');
          setImportBackupPassphrase('');
          const r = data.importResult;
          showToast(`加密备份恢复完成：新增 ${r.added} 条，更新 ${r.updated} 条，跳过 ${r.skipped} 条`);
          setTab('codes');
        } catch (err) {
          showToast(err.message || '解密导入备份失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handlePolicyChange = async (patch) => {
        try {
          const data = await apiFetch('/vault/policy', {
            method: 'PUT',
            body: JSON.stringify(patch),
          });
          setOverview((prev) => (prev ? { ...prev, status: data.status } : prev));
          if (patch.blurCodesByDefault !== undefined) {
            setBlurCodes(Boolean(patch.blurCodesByDefault));
          }
          showToast('安全策略已更新');
        } catch (err) {
          showToast(err.message || '更新策略失败', 'err');
        }
      };

      const handleSavePassphrase = async (e) => {
        e.preventDefault();
        if (newPass !== confirmPass) {
          showToast('两次输入的新主口令不一致', 'err');
          return;
        }
        setBusy(true);
        try {
          const data = await apiFetch('/vault/passphrase', {
            method: 'POST',
            body: JSON.stringify({ currentPassphrase: curPass, newPassphrase: newPass }),
          });
          setCurPass('');
          setNewPass('');
          setConfirmPass('');
          setOverview((prev) => (prev ? { ...prev, status: data.status } : prev));
          showToast('已启用主加密口令保护（scrypt + AES-256-GCM）');
        } catch (err) {
          showToast(err.message || '设置主口令失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleClearPassphrase = async () => {
        setBusy(true);
        try {
          const data = await apiFetch('/vault/passphrase', {
            method: 'POST',
            body: JSON.stringify({ currentPassphrase: curPass, clear: true }),
          });
          setCurPass('');
          setOverview((prev) => (prev ? { ...prev, status: data.status } : prev));
          showToast('已切回本地自动封装模式（免登录直入）');
        } catch (err) {
          showToast(err.message || '切换封装模式失败', 'err');
        } finally {
          setBusy(false);
        }
      };

      const handleClearAudit = async () => {
        try {
          const data = await apiFetch('/audit', { method: 'DELETE' });
          applyOverview(data);
          showToast('已清空审计日志');
        } catch (err) {
          showToast(err.message || '清空日志失败', 'err');
        }
      };

      const handleCloudConfigToggle = async (patch) => {
        try {
          const data = await apiFetch('/cloud/config', {
            method: 'PUT',
            body: JSON.stringify(patch),
          });
          setOverview((prev) => (prev ? { ...prev, cloudSync: data.cloudSync } : prev));
          showToast('云同步配置已更新');
        } catch (err) {
          showToast(err.message || '更新云同步配置失败', 'err');
        }
      };

      const handleCloudSync = async (mode = 'sync') => {
        setCloudBusy(true);
        try {
          const data = await apiFetch('/cloud/sync', {
            method: 'POST',
            body: JSON.stringify({ mode }),
          });
          applyOverview(data);
          const r = data.syncResult || {};
          if (r.needsSecondaryPassphrase) {
            showToast('远端分片受独立二次口令保护，请先输入二次口令解密恢复', 'err');
          } else if (r.direction === 'up-to-date') {
            showToast('本地与凭据中心云端分片已是最新一致');
          } else if (r.direction === 'noop') {
            showToast('本地与远端均暂无令牌可同步');
          } else {
            showToast(`同步成功（${r.direction || mode} · rev ${r.revision ?? 0}）`);
          }
        } catch (err) {
          showToast(err.message || '云同步失败', 'err');
          void loadOverview({ silent: true });
        } finally {
          setCloudBusy(false);
        }
      };

      const handleUnlockRemoteCloud = async (e) => {
        e.preventDefault();
        if (!remoteUnlockPass) return;
        setCloudBusy(true);
        try {
          const data = await apiFetch('/cloud/unlock-remote', {
            method: 'POST',
            body: JSON.stringify({
              passphrase: remoteUnlockPass,
              rememberLocally: remoteUnlockRemember,
            }),
          });
          setRemoteUnlockPass('');
          applyOverview(data);
          showToast(`已解密并恢复 ${data.entries?.length ?? 0} 条 2FA 令牌`);
        } catch (err) {
          showToast(err.message || '二次口令解密失败', 'err');
        } finally {
          setCloudBusy(false);
        }
      };

      const handleGenerateSecPass = async () => {
        try {
          const data = await apiFetch('/passphrase/generate', { method: 'POST', body: '{}' });
          setSecNewPass(data.passphrase);
          setSecConfirmPass(data.passphrase);
          await copyToClipboard(data.passphrase);
          showToast('已生成独立二次口令并复制到剪贴板，请务必妥善保存！');
        } catch (err) {
          showToast(err.message || '生成口令失败', 'err');
        }
      };

      const handleEnableDoubleEncrypt = async (e) => {
        e.preventDefault();
        if (secNewPass !== secConfirmPass) {
          showToast('两次输入的 2FA 二次口令不一致', 'err');
          return;
        }
        setCloudBusy(true);
        try {
          const data = await apiFetch('/cloud/secondary-passphrase', {
            method: 'POST',
            body: JSON.stringify({
              mode: 'double-encrypted',
              currentPassphrase: secCurPass,
              newPassphrase: secNewPass,
              rememberLocally: secRemember,
            }),
          });
          setSecCurPass('');
          setSecNewPass('');
          setSecConfirmPass('');
          applyOverview(data);
          showToast('已启用 2FA 独立二次口令双层加密并同步到云端分片');
        } catch (err) {
          showToast(err.message || '设置独立二次口令失败', 'err');
        } finally {
          setCloudBusy(false);
        }
      };

      const handleSwitchToAuthShared = async () => {
        setCloudBusy(true);
        try {
          const data = await apiFetch('/cloud/secondary-passphrase', {
            method: 'POST',
            body: JSON.stringify({
              mode: 'auth-shared',
              currentPassphrase: secCurPass,
            }),
          });
          setSecCurPass('');
          applyOverview(data);
          showToast('已切换为凭据中心共享口令同步（单层强加密）');
        } catch (err) {
          showToast(err.message || '切换加密模式失败', 'err');
        } finally {
          setCloudBusy(false);
        }
      };

      const handleForgetSecPass = async () => {
        try {
          const data = await apiFetch('/cloud/forget-passphrase', { method: 'POST', body: '{}' });
          setOverview((prev) => (prev ? { ...prev, cloudSync: data.cloudSync } : prev));
          showToast('已清除本机记住的 2FA 二次口令，下次同步需重新输入');
        } catch (err) {
          showToast(err.message || '清除失败', 'err');
        }
      };

      // Loading State
      if (loading && !overview) {
        return h(
          ScrollPage,
          { className: 'tfa-root tfa-page' },
          h('div', { className: 'tfa-empty' }, '正在加载 2FA 强加密保险库...'),
        );
      }

      // Locked Gate View
      if (!status.unlocked) {
        const isPassphraseMode = status.protectionMode === 'passphrase';
        return h(
          ScrollPage,
          { className: 'tfa-root tfa-page' },
          h(
            'form',
            { className: 'tfa-card tfa-gate-card tfa-stack', onSubmit: handleUnlock },
            h(
              'div',
              { className: 'tfa-brand' },
              h('div', { className: 'tfa-brand-icon' }, h(ShieldKeySvg, { size: 20 })),
              h(
                'div',
                null,
                h('h2', { className: 'tfa-title' }, '2FA 保险库已锁定'),
                h(
                  'p',
                  { className: 'tfa-subtitle' },
                  isPassphraseMode
                    ? '已开启主加密口令保护，请输入主口令解密本地 AES-256-GCM 密文库。'
                    : '会话已手动暂停并清除内存密钥，点击下方按钮立即恢复。',
                ),
              ),
            ),
            isPassphraseMode
              ? h(
                  'div',
                  { className: 'tfa-field' },
                  h('label', { className: 'tfa-label' }, '主加密口令'),
                  h('input', {
                    type: 'password',
                    className: 'tfa-input',
                    autoFocus: true,
                    required: true,
                    placeholder: '输入至少 8 位主加密口令',
                    value: unlockPassphrase,
                    onChange: (e) => setUnlockPassphrase(e.target.value),
                  }),
                )
              : null,
            h(
              'button',
              { type: 'submit', className: 'tfa-btn tfa-btn-primary tfa-btn-block', disabled: busy },
              busy ? '解锁中...' : (isPassphraseMode ? '解锁 2FA 保险库' : '恢复 2FA 会话'),
            ),
          ),
          toast
            ? h(
                'div',
                { className: 'tfa-toast' },
                h('span', { className: `tfa-dot ${toast.type === 'err' ? 'is-err' : 'is-ok'}` }),
                h('span', null, toast.text),
              )
            : null,
        );
      }

      // Main Unlocked Workbench
      return h(
        ScrollPage,
        { className: 'tfa-root tfa-page' },

        // Header Row
        h(
          'div',
          { className: 'tfa-toolbar' },
          h(
            'div',
            { className: 'tfa-brand' },
            h('div', { className: 'tfa-brand-icon' }, h(ShieldKeySvg, { size: 20 })),
            h(
              'div',
              null,
              h(
                'div',
                { className: 'tfa-row' },
                h('h1', { className: 'tfa-title' }, '2FA 验证器'),
                h(
                  'span',
                  { className: `tfa-badge ${status.protectionMode === 'passphrase' ? 'tfa-badge-purple' : 'tfa-badge-ok'}` },
                  status.protectionMode === 'passphrase' ? '主口令加密' : '本地封装已就绪',
                ),
              ),
              h('p', { className: 'tfa-subtitle' }, 'TOTP / HOTP / Steam 动态验证码 · 二维码识图 / 截屏粘贴 · 恢复码管理 · AES-256-GCM 强加密'),
            ),
          ),
          h(
            'div',
            { className: 'tfa-actions' },
            h(
              'button',
              {
                type: 'button',
                className: 'tfa-btn tfa-btn-primary',
                onClick: () => setEntryModal(emptyEntryForm()),
              },
              '+ 新增令牌',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'tfa-btn',
                disabled: cloudBusy || !authCh.ready,
                title: authCh.ready ? `通过凭据中心同步 ${cloudSync.shardFile}` : '请先在凭据中心配置 GitHub 私有仓库',
                onClick: () => void handleCloudSync('sync'),
              },
              cloudBusy ? '同步中...' : '云同步',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'tfa-btn',
                onClick: () => setTab('import'),
              },
              '导入 / 备份',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'tfa-btn',
                onClick: () => setBlurCodes((v) => !v),
              },
              blurCodes ? '显示验证码' : '隐私遮罩',
            ),
            h(
              'button',
              {
                type: 'button',
                className: 'tfa-btn tfa-btn-ghost',
                onClick: handleLock,
                disabled: busy,
              },
              '锁定',
            ),
          ),
        ),

        // 4-Tile Operational Overview Hero Strip
        h(
          'div',
          { className: 'tfa-hero-grid' },
          h(
            'div',
            {
              className: 'tfa-hero-card tfa-hero-clickable',
              onClick: () => { setTab('codes'); setActiveGroup('ALL'); },
            },
            h('div', { className: 'tfa-hero-top' }, h('span', { className: 'tfa-hero-label' }, '全部 2FA 令牌'), h('span', { className: 'tfa-dot is-ok is-pulse' })),
            h('div', { className: 'tfa-hero-val tfa-mono' }, String(status.counts?.total || 0)),
            h('div', { className: 'tfa-hero-sub' }, `TOTP ${status.counts?.totp || 0} · HOTP ${status.counts?.hotp || 0} · Steam ${status.counts?.steam || 0}`),
          ),
          h(
            'div',
            {
              className: 'tfa-hero-card tfa-hero-clickable',
              onClick: () => { setTab('codes'); setActiveGroup('FAV'); },
            },
            h('div', { className: 'tfa-hero-top' }, h('span', { className: 'tfa-hero-label' }, '置顶常用'), h('span', { className: 'tfa-dot is-warn' })),
            h('div', { className: 'tfa-hero-val tfa-mono' }, String(status.counts?.favorites || 0)),
            h('div', { className: 'tfa-hero-sub' }, '星标令牌优先排在最前方'),
          ),
          h(
            'div',
            {
              className: 'tfa-hero-card tfa-hero-clickable',
              onClick: () => setTab('codes'),
            },
            h('div', { className: 'tfa-hero-top' }, h('span', { className: 'tfa-hero-label' }, '可用恢复码条目'), h('span', { className: 'tfa-dot is-info' })),
            h('div', { className: 'tfa-hero-val tfa-mono' }, String(status.counts?.withRecovery || 0)),
            h('div', { className: 'tfa-hero-sub' }, '支持逐条标记已用/未用'),
          ),
          h(
            'div',
            {
              className: 'tfa-hero-card tfa-hero-clickable',
              onClick: () => setTab('security'),
            },
            h(
              'div',
              { className: 'tfa-hero-top' },
              h('span', { className: 'tfa-hero-label' }, '凭据中心云分片'),
              h('span', {
                className: `tfa-dot ${
                  cloudSync.needsSecondaryPassphrase
                    ? 'is-warn'
                    : authCh.ready
                      ? 'is-ok'
                      : 'is-subtle'
                }`,
              }),
            ),
            h(
              'div',
              { className: 'tfa-hero-val' },
              cloudSync.needsSecondaryPassphrase
                ? '待输入二次口令'
                : authCh.ready
                  ? (cloudSync.encryptionMode === 'double-encrypted' ? '双层加密同步' : '共享口令同步')
                  : '仅本地存储',
            ),
            h(
              'div',
              { className: 'tfa-hero-sub' },
              authCh.ready
                ? `${cloudSync.shardFile} · rev ${cloudSync.remoteRevision || 0}`
                : (authCh.available ? '请在凭据中心完成私库配置' : '未检测到 wgq-auth 凭据中心'),
            ),
          ),
        ),

        // Global Remote Secondary Passphrase Unlock Banner (for restoring double-encrypted shard on a new device)
        cloudSync.needsSecondaryPassphrase && authCh.ready
          ? h(
              'form',
              { className: 'tfa-card tfa-stack', onSubmit: handleUnlockRemoteCloud },
              h(
                'div',
                { className: 'tfa-row tfa-between' },
                h(
                  'div',
                  null,
                  h('div', { className: 'tfa-strong' }, `检测到远端双层加密 2FA 分片（${cloudSync.shardFile}）`),
                  h('div', { className: 'tfa-xs tfa-muted' }, '你已在云端开启 2FA 独立二次口令双层加密。请输入二次口令立即解密并恢复全部令牌与恢复码。'),
                ),
                h('span', { className: 'tfa-badge tfa-badge-purple' }, '双层加密 · 待解锁'),
              ),
              h(
                'div',
                { className: 'tfa-input-row' },
                h('input', {
                  type: 'password',
                  className: 'tfa-input',
                  required: true,
                  minLength: 8,
                  placeholder: '输入 2FA 独立二次口令（至少 8 位）',
                  value: remoteUnlockPass,
                  onChange: (e) => setRemoteUnlockPass(e.target.value),
                }),
                h(
                  'button',
                  { type: 'submit', className: 'tfa-btn tfa-btn-primary', disabled: cloudBusy },
                  cloudBusy ? '解密恢复中...' : '解密并恢复令牌',
                ),
              ),
              h(
                'label',
                { className: 'tfa-check-row' },
                h('input', {
                  type: 'checkbox',
                  checked: remoteUnlockRemember,
                  onChange: (e) => setRemoteUnlockRemember(e.target.checked),
                }),
                '在本机使用 0600 密钥安全记住此二次口令（后续免重复输入；公共电脑请取消勾选）',
              ),
            )
          : null,

        // Segmented Navigation
        h(
          'div',
          { className: 'tfa-topbar' },
          h(
            'div',
            { className: 'tfa-seg-tabs', role: 'tablist' },
            h(
              'button',
              {
                type: 'button',
                role: 'tab',
                className: `tfa-seg-tab${tab === 'codes' ? ' is-active' : ''}`,
                onClick: () => setTab('codes'),
              },
              '实时验证码',
              h('span', { className: 'tfa-pill' }, String(entries.length)),
            ),
            h(
              'button',
              {
                type: 'button',
                role: 'tab',
                className: `tfa-seg-tab${tab === 'import' ? ' is-active' : ''}`,
                onClick: () => setTab('import'),
              },
              '导入与加密备份',
            ),
            h(
              'button',
              {
                type: 'button',
                role: 'tab',
                className: `tfa-seg-tab${tab === 'security' ? ' is-active' : ''}`,
                onClick: () => setTab('security'),
              },
              '安全与策略',
            ),
            h(
              'button',
              {
                type: 'button',
                role: 'tab',
                className: `tfa-seg-tab${tab === 'audit' ? ' is-active' : ''}`,
                onClick: () => setTab('audit'),
              },
              '审计日志',
              h('span', { className: 'tfa-pill' }, String(audit.length)),
            ),
          ),
          h(
            'button',
            {
              type: 'button',
              className: 'tfa-btn tfa-btn-xs',
              onClick: () => void loadOverview({ silent: true }),
            },
            '刷新',
          ),
        ),

        // TAB 1: Live Codes
        tab === 'codes'
          ? h(
              'div',
              { className: 'tfa-stack' },
              // Filter & Search Bar
              h(
                'div',
                { className: 'tfa-filter-bar' },
                h(
                  'div',
                  { className: 'tfa-search-wrap' },
                  h('input', {
                    type: 'search',
                    className: 'tfa-input',
                    placeholder: '搜索服务名、账号、分组、标签或备注...',
                    value: search,
                    onChange: (e) => setSearch(e.target.value),
                  }),
                ),
                h(
                  'div',
                  { className: 'tfa-filter-pills' },
                  h(
                    'button',
                    {
                      type: 'button',
                      className: `tfa-filter-pill${activeGroup === 'ALL' ? ' is-active' : ''}`,
                      onClick: () => setActiveGroup('ALL'),
                    },
                    `全部 (${entries.length})`,
                  ),
                  h(
                    'button',
                    {
                      type: 'button',
                      className: `tfa-filter-pill${activeGroup === 'FAV' ? ' is-active' : ''}`,
                      onClick: () => setActiveGroup('FAV'),
                    },
                    `置顶 (${status.counts?.favorites || 0})`,
                  ),
                  ...(overview?.groups || [])
                    .filter((g) => g.count > 0 || GROUP_PRESETS.includes(g.name))
                    .map((g) =>
                      h(
                        'button',
                        {
                          key: g.name,
                          type: 'button',
                          className: `tfa-filter-pill${activeGroup === g.name ? ' is-active' : ''}`,
                          onClick: () => setActiveGroup(g.name),
                        },
                        `${g.name} (${g.count})`,
                      ),
                    ),
                ),
              ),

              // Token Cards Grid or Empty State
              filteredEntries.length === 0
                ? h(
                    'div',
                    { className: 'tfa-empty' },
                    h('div', { className: 'tfa-strong' }, entries.length === 0 ? '还没有保存任何 2FA 令牌' : '没有匹配当前筛选条件的令牌'),
                    h(
                      'div',
                      { className: 'tfa-xs tfa-muted' },
                      entries.length === 0
                        ? '支持上传/拖拽/粘贴二维码图片（Ctrl+V）、手动输入 Base32 密钥，或导入 Google Authenticator 迁移二维码。'
                        : '试试清空搜索关键词或切换回「全部」分组。',
                    ),
                    entries.length === 0
                      ? h(
                          'div',
                          { className: 'tfa-actions' },
                          h(
                            'button',
                            {
                              type: 'button',
                              className: 'tfa-btn tfa-btn-primary',
                              onClick: () => setEntryModal(emptyEntryForm()),
                            },
                            '+ 添加第一个 2FA 令牌',
                          ),
                          h(
                            'button',
                            {
                              type: 'button',
                              className: 'tfa-btn',
                              onClick: () => setTab('import'),
                            },
                            '从 Google Authenticator / URI 导入',
                          ),
                        )
                      : null,
                  )
                : h(
                    'div',
                    { className: 'tfa-token-grid' },
                    filteredEntries.map((item) => {
                      const isHotp = item.type === 'hotp';
                      const period = item.otp?.period || item.period || 30;
                      const rem = isHotp
                        ? 0
                        : Math.max(0, Math.ceil(((item.otp?.validUntilMs || effectiveNowMs) - effectiveNowMs) / 1000));
                      const tone = !isHotp && rem <= 3 ? ' is-err' : !isHotp && rem <= 7 ? ' is-warn' : '';
                      const isCopied = copiedId === item.id;
                      const recTotal = item.recoverySummary?.total || 0;
                      const recRem = item.recoverySummary?.remaining || 0;

                      return h(
                        'div',
                        {
                          key: item.id,
                          className: `tfa-token-card${item.favorite ? ' is-favorite' : ''}`,
                        },
                        // Card Header
                        h(
                          'div',
                          { className: 'tfa-token-head' },
                          h(
                            'div',
                            { className: 'tfa-token-ident' },
                            h('div', { className: 'tfa-avatar' }, initialsOf(item.issuer, item.account)),
                            h(
                              'div',
                              { className: 'tfa-ident-text' },
                              h('div', { className: 'tfa-issuer', title: item.issuer }, item.issuer),
                              h('div', { className: 'tfa-account', title: item.account }, item.account),
                            ),
                          ),
                          h(
                            'button',
                            {
                              type: 'button',
                              className: `tfa-star-btn${item.favorite ? ' is-active' : ''}`,
                              title: item.favorite ? '取消置顶' : '置顶该令牌',
                              onClick: () => void handleToggleFavorite(item),
                            },
                            h(StarSvg, { filled: item.favorite }),
                          ),
                        ),

                        // OTP Display Box
                        h(
                          'div',
                          { className: 'tfa-code-box' },
                          h(
                            'button',
                            {
                              type: 'button',
                              className: 'tfa-code-btn',
                              title: '点击复制验证码',
                              onClick: () => void handleCopyCode(item),
                            },
                            h(
                              'span',
                              { className: `tfa-code-value${tone}${blurCodes ? ' is-blurred' : ''}` },
                              formatOtpCode(item.otp?.code, item.type),
                            ),
                            !isHotp && policy.showNextCode && item.otp?.nextCode
                              ? h(
                                  'span',
                                  { className: 'tfa-next-code' },
                                  isCopied ? '✓ 已复制到剪贴板' : `下一组: ${formatOtpCode(item.otp.nextCode, item.type)}`,
                                )
                              : h(
                                  'span',
                                  { className: 'tfa-next-code' },
                                  isCopied
                                    ? '✓ 已复制到剪贴板'
                                    : isHotp
                                      ? `HOTP 计数 #${item.counter ?? 0}`
                                      : '点击验证码一键复制',
                                ),
                          ),
                          isHotp
                            ? h(
                                'button',
                                {
                                  type: 'button',
                                  className: 'tfa-btn tfa-btn-xs',
                                  onClick: () => void handleHotpNext(item),
                                },
                                '下一个',
                              )
                            : h(CountdownRing, { remaining: rem, period }),
                        ),

                        // Badges & Tags
                        h(
                          'div',
                          { className: 'tfa-token-meta' },
                          h(
                            'div',
                            { className: 'tfa-chips' },
                            h('span', { className: 'tfa-badge tfa-badge-subtle' }, item.group || '其他'),
                            h(
                              'span',
                              { className: `tfa-badge ${item.type === 'steam' ? 'tfa-badge-purple' : item.type === 'hotp' ? 'tfa-badge-warn' : 'tfa-badge-info'}` },
                              item.type.toUpperCase(),
                            ),
                            item.algorithm !== 'SHA1'
                              ? h('span', { className: 'tfa-chip' }, item.algorithm)
                              : null,
                            ...(item.tags || []).slice(0, 3).map((t) => h('span', { key: t, className: 'tfa-chip' }, t)),
                          ),
                          recTotal > 0
                            ? h(
                                'button',
                                {
                                  type: 'button',
                                  className: 'tfa-btn tfa-btn-xs tfa-btn-ghost',
                                  onClick: () => void openInspectModal(item, 'recovery'),
                                },
                                `恢复码 ${recRem}/${recTotal}`,
                              )
                            : null,
                        ),

                        // Card Actions
                        h(
                          'div',
                          { className: 'tfa-token-ops' },
                          h(
                            'div',
                            { className: 'tfa-actions' },
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-xs tfa-btn-primary',
                                onClick: () => void handleCopyCode(item),
                              },
                              isCopied ? '已复制' : '复制',
                            ),
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-xs',
                                onClick: () => void openInspectModal(item, 'verify'),
                              },
                              '校验',
                            ),
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-xs',
                                onClick: () => void openInspectModal(item, 'reveal'),
                              },
                              '迁移 URI',
                            ),
                          ),
                          h(
                            'div',
                            { className: 'tfa-actions' },
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-xs tfa-btn-ghost',
                                onClick: () => setEntryModal(emptyEntryForm(item)),
                              },
                              '编辑',
                            ),
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-xs tfa-btn-danger',
                                onClick: () => setConfirmDelete(item),
                              },
                              '删除',
                            ),
                          ),
                        ),
                      );
                    }),
                  ),
            )
          : null,

        // TAB 2: Batch Import & Encrypted Backup
        tab === 'import'
          ? h(
              'div',
              { className: 'tfa-stack' },
              // URI & Google Authenticator Batch Import Card
              h(
                'div',
                { className: 'tfa-card tfa-stack' },
                h(
                  'div',
                  { className: 'tfa-card-head' },
                  h(
                    'div',
                    null,
                    h('h2', { className: 'tfa-card-title' }, '二维码识图 / 批量导入 otpauth:// 与 Google Authenticator 迁移码'),
                    h('div', { className: 'tfa-xs tfa-muted' }, '可直接上传多张二维码图片、拖拽图片到此或按 Ctrl+V 粘贴截图（支持普通 2FA 二维码及 Google Authenticator 迁移二维码），也可手动每行粘贴一条 URI。'),
                  ),
                ),
                h(
                  'div',
                  {
                    className: `tfa-qr-drop${importDragOver ? ' is-dragover' : ''}`,
                    onDragOver: (e) => { e.preventDefault(); setImportDragOver(true); },
                    onDragLeave: () => setImportDragOver(false),
                    onDrop: (e) => {
                      e.preventDefault();
                      setImportDragOver(false);
                      void handleImportQrFiles(e.dataTransfer?.files);
                    },
                  },
                  h(
                    'div',
                    { className: 'tfa-qr-drop-info' },
                    h('span', { className: 'tfa-strong' }, qrDecoding ? '正在本地识别二维码图片...' : '上传 / 拖拽二维码图片，或直接按 Ctrl+V 粘贴截图'),
                    h('span', { className: 'tfa-xs tfa-muted' }, '支持同时选择多张 PNG / JPG / WebP 截图，纯本地解码，图片绝不上传外网。'),
                  ),
                  h(
                    'div',
                    { className: 'tfa-actions' },
                    h('input', {
                      ref: importQrInputRef,
                      type: 'file',
                      accept: 'image/*',
                      multiple: true,
                      className: 'tfa-file-hidden',
                      onChange: (e) => void handleImportQrFiles(e.target.files),
                    }),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-primary tfa-btn-sm',
                        disabled: qrDecoding || busy,
                        onClick: () => importQrInputRef.current && importQrInputRef.current.click(),
                      },
                      qrDecoding ? '识别中...' : '选择二维码图片（可多选）',
                    ),
                  ),
                ),
                h(
                  'div',
                  { className: 'tfa-field' },
                  h('label', { className: 'tfa-label' }, '导入内容（每行一条）'),
                  h('textarea', {
                    className: 'tfa-textarea tfa-mono',
                    rows: 5,
                    placeholder: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub\notpauth-migration://offline?data=...',
                    value: importText,
                    onChange: (e) => {
                      setImportText(e.target.value);
                      setImportPreview(null);
                    },
                  }),
                ),
                h(
                  'div',
                  { className: 'tfa-toolbar' },
                  h(
                    'div',
                    { className: 'tfa-row' },
                    h('span', { className: 'tfa-label' }, '导入默认分组:'),
                    h(
                      'select',
                      {
                        className: 'tfa-select tfa-select-sm',
                        value: importGroup,
                        onChange: (e) => setImportGroup(e.target.value),
                      },
                      GROUP_PRESETS.map((g) => h('option', { key: g, value: g }, g)),
                    ),
                    h(
                      'label',
                      { className: 'tfa-check-row' },
                      h('input', {
                        type: 'checkbox',
                        checked: importSkipDup,
                        onChange: (e) => setImportSkipDup(e.target.checked),
                      }),
                      '自动跳过已存在的重复密钥',
                    ),
                  ),
                  h(
                    'div',
                    { className: 'tfa-actions' },
                    h(
                      'button',
                      { type: 'button', className: 'tfa-btn', disabled: busy, onClick: () => void handleParseImport() },
                      '解析预览',
                    ),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-primary',
                        disabled: busy || !importText.trim(),
                        onClick: handleCommitImport,
                      },
                      '确认导入',
                    ),
                  ),
                ),
                importPreview
                  ? h(
                      'div',
                      { className: 'tfa-stack' },
                      h(
                        'div',
                        { className: 'tfa-alert tfa-alert-ok' },
                        `共识别 ${importPreview.summary.totalParsed} 条：新增 ${importPreview.summary.newCount} 条，重复 ${importPreview.summary.duplicateCount} 条，错误 ${importPreview.summary.errorCount} 条。`,
                      ),
                      importPreview.items.length > 0
                        ? h(
                            'div',
                            { className: 'tfa-table-wrap tfa-scroll-table' },
                            h(
                              'table',
                              { className: 'tfa-table' },
                              h(
                                'thead',
                                null,
                                h('tr', null, h('th', null, '发行方'), h('th', null, '账号'), h('th', null, '类型/算法'), h('th', null, '状态')),
                              ),
                              h(
                                'tbody',
                                null,
                                importPreview.items.map((it) =>
                                  h(
                                    'tr',
                                    { key: `${it.index}-${it.fingerprint}` },
                                    h('td', { className: 'tfa-strong' }, it.issuer),
                                    h('td', null, it.account),
                                    h('td', { className: 'tfa-mono' }, `${it.type.toUpperCase()} / ${it.algorithm} / ${it.digits}位`),
                                    h(
                                      'td',
                                      null,
                                      it.duplicate
                                        ? h('span', { className: 'tfa-badge tfa-badge-warn' }, '已存在重复')
                                        : h('span', { className: 'tfa-badge tfa-badge-ok' }, '可新增'),
                                    ),
                                  ),
                                ),
                              ),
                            ),
                          )
                        : null,
                      importPreview.errors.length > 0
                        ? h(
                            'div',
                            { className: 'tfa-alert tfa-alert-err' },
                            importPreview.errors.map((er, idx) =>
                              h('div', { key: idx }, `第 ${er.lineNumber} 行: ${er.error}`),
                            ),
                          )
                        : null,
                    )
                  : null,
              ),

              // Encrypted Backup Export & Import Grid
              h(
                'div',
                { className: 'tfa-grid-2' },
                h(
                  'form',
                  { className: 'tfa-card tfa-stack', onSubmit: handleExportBackup },
                  h('h2', { className: 'tfa-card-title' }, '导出强加密备份 (.enc.json)'),
                  h('div', { className: 'tfa-xs tfa-muted' }, '使用独立备份口令通过 scrypt (N=65536) + HKDF-SHA256 + AES-256-GCM 打包全部令牌与恢复码，可安全跨机迁移。'),
                  h(
                    'div',
                    { className: 'tfa-field' },
                    h('label', { className: 'tfa-label' }, '备份加密口令（至少 8 位）'),
                    h(
                      'div',
                      { className: 'tfa-input-row' },
                      h('input', {
                        type: 'password',
                        className: 'tfa-input',
                        required: true,
                        minLength: 8,
                        placeholder: '输入或随机生成备份口令',
                        value: exportPassphrase,
                        onChange: (e) => setExportPassphrase(e.target.value),
                      }),
                      h(
                        'button',
                        { type: 'button', className: 'tfa-btn tfa-btn-sm', onClick: handleGenerateBackupPass },
                        '随机生成',
                      ),
                    ),
                  ),
                  h(
                    'button',
                    { type: 'submit', className: 'tfa-btn tfa-btn-primary', disabled: busy || entries.length === 0 },
                    `导出全部 ${entries.length} 条令牌密文`,
                  ),
                ),

                h(
                  'form',
                  { className: 'tfa-card tfa-stack', onSubmit: handleImportBackup },
                  h('h2', { className: 'tfa-card-title' }, '从加密备份恢复 (.enc.json)'),
                  h('div', { className: 'tfa-xs tfa-muted' }, '选择之前导出的 .enc.json 备份文件并输入对应备份口令，自动去重合并到当前保险库。'),
                  h(
                    'div',
                    { className: 'tfa-field' },
                    h('label', { className: 'tfa-label' }, '选择备份文件'),
                    h('input', {
                      type: 'file',
                      accept: '.json',
                      className: 'tfa-input',
                      onChange: handleBackupFileSelected,
                    }),
                  ),
                  h(
                    'div',
                    { className: 'tfa-field' },
                    h('label', { className: 'tfa-label' }, '或粘贴备份 JSON'),
                    h('textarea', {
                      className: 'tfa-textarea tfa-mono',
                      rows: 3,
                      placeholder: '{"format":"wgq-dsh-2fa-backup", ...}',
                      value: importBackupJson,
                      onChange: (e) => setImportBackupJson(e.target.value),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'tfa-field' },
                    h('label', { className: 'tfa-label' }, '备份解密口令'),
                    h('input', {
                      type: 'password',
                      className: 'tfa-input',
                      required: true,
                      placeholder: '输入导出时设置的口令',
                      value: importBackupPassphrase,
                      onChange: (e) => setImportBackupPassphrase(e.target.value),
                    }),
                  ),
                  h(
                    'button',
                    { type: 'submit', className: 'tfa-btn tfa-btn-primary', disabled: busy || !importBackupJson.trim() },
                    '解密并合并导入',
                  ),
                ),
              ),
            )
          : null,

        // TAB 3: Security & Policy (+ wgq-auth Cloud Shard Sync)
        tab === 'security'
          ? h(
              'div',
              { className: 'tfa-stack' },
              // wgq-auth Independent Encrypted Shard Sync Card
              h(
                'div',
                { className: 'tfa-card tfa-stack' },
                h(
                  'div',
                  { className: 'tfa-card-head' },
                  h(
                    'div',
                    null,
                    h(
                      'div',
                      { className: 'tfa-row' },
                      h('h2', { className: 'tfa-card-title' }, '凭据中心 (wgq-auth) 独立加密分片同步'),
                      h(
                        'span',
                        { className: `tfa-badge ${authCh.ready ? 'tfa-badge-ok' : 'tfa-badge-warn'}` },
                        authCh.ready
                          ? `已连接 · ${authCh.repoUrl}`
                          : !authCh.available
                            ? '未检测到凭据中心'
                            : !authCh.compatible
                              ? '需升级/重启凭据中心'
                              : '凭据中心未就绪',
                      ),
                      h(
                        'span',
                        { className: `tfa-badge ${cloudSync.encryptionMode === 'double-encrypted' ? 'tfa-badge-purple' : 'tfa-badge-info'}` },
                        cloudSync.encryptionMode === 'double-encrypted' ? '双层加密（独立二次口令）' : '单层强加密（共享私库口令）',
                      ),
                    ),
                    h(
                      'div',
                      { className: 'tfa-xs tfa-muted' },
                      `复用凭据中心已验证的 GitHub 私有仓库与 PAT，将 2FA 密钥存入独立密文分片 ${cloudSync.shardFile}（与 vault.enc.json 物理隔离，支持多机墓碑合并与新电脑自动恢复）。`,
                    ),
                  ),
                  h(
                    'div',
                    { className: 'tfa-actions' },
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-primary tfa-btn-sm',
                        disabled: cloudBusy || !authCh.ready,
                        onClick: () => void handleCloudSync('sync'),
                      },
                      cloudBusy ? '同步中...' : '立即同步合并',
                    ),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-sm',
                        disabled: cloudBusy || !authCh.ready,
                        onClick: () => void handleCloudSync('pull'),
                      },
                      '从云端拉取恢复',
                    ),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-sm tfa-btn-danger',
                        disabled: cloudBusy || !authCh.ready,
                        onClick: () => setConfirmForcePush(true),
                      },
                      '强制覆盖云端',
                    ),
                  ),
                ),

                cloudSync.lastSyncError
                  ? h('div', { className: 'tfa-alert tfa-alert-err' }, `上次同步提示：${cloudSync.lastSyncError}`)
                  : null,

                h(
                  'div',
                  { className: 'tfa-grid-2' },
                  // Left column: Sync switches & status
                  h(
                    'div',
                    { className: 'tfa-subcard tfa-stack' },
                    h('div', { className: 'tfa-strong' }, '自动同步策略'),
                    h(
                      'div',
                      null,
                      h(
                        'div',
                        { className: 'tfa-setting-row' },
                        h(
                          'div',
                          { className: 'tfa-setting-info' },
                          h('span', { className: 'tfa-strong' }, '启用凭据中心分片同步'),
                          h('span', { className: 'tfa-xs tfa-muted' }, '关闭后仅保留本地加密存储，不再读写云端分片'),
                        ),
                        h(Switch, {
                          checked: Boolean(cloudSync.enabled),
                          label: '启用凭据中心分片同步',
                          onChange: (v) => void handleCloudConfigToggle({ enabled: v }),
                        }),
                      ),
                      h(
                        'div',
                        { className: 'tfa-setting-row' },
                        h(
                          'div',
                          { className: 'tfa-setting-info' },
                          h('span', { className: 'tfa-strong' }, '增删改后自动加密推送'),
                          h('span', { className: 'tfa-xs tfa-muted' }, '新增令牌、标记恢复码或删除后自动后台同步'),
                        ),
                        h(Switch, {
                          checked: Boolean(cloudSync.autoSyncOnWrite),
                          disabled: !cloudSync.enabled,
                          label: '增删改后自动加密推送',
                          onChange: (v) => void handleCloudConfigToggle({ autoSyncOnWrite: v }),
                        }),
                      ),
                      h(
                        'div',
                        { className: 'tfa-setting-row' },
                        h(
                          'div',
                          { className: 'tfa-setting-info' },
                          h('span', { className: 'tfa-strong' }, '打开面板自动拉取合并'),
                          h('span', { className: 'tfa-xs tfa-muted' }, '新电脑安装插件后打开即自动恢复最新 2FA 令牌'),
                        ),
                        h(Switch, {
                          checked: Boolean(cloudSync.autoPullOnOpen),
                          disabled: !cloudSync.enabled,
                          label: '打开面板自动拉取合并',
                          onChange: (v) => void handleCloudConfigToggle({ autoPullOnOpen: v }),
                        }),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'tfa-xs tfa-muted tfa-stack' },
                      h('div', null, `远端分片文件：${cloudSync.shardFile}`),
                      h('div', null, `最近同步：${formatTime(cloudSync.lastSyncAt)} · 方向：${cloudSync.lastSyncDirection || '-'} · 云端 rev ${cloudSync.remoteRevision || 0}`),
                    ),
                  ),

                  // Right column: Optional 2FA independent secondary passphrase (double encryption)
                  h(
                    'form',
                    { className: 'tfa-subcard tfa-stack', onSubmit: handleEnableDoubleEncrypt },
                    h(
                      'div',
                      { className: 'tfa-row tfa-between' },
                      h('div', { className: 'tfa-strong' }, '可选：独立 2FA 二次口令（双层加密）'),
                      h(
                        'span',
                        { className: `tfa-badge ${cloudSync.encryptionMode === 'double-encrypted' ? 'tfa-badge-purple' : 'tfa-badge-subtle'}` },
                        cloudSync.encryptionMode === 'double-encrypted' ? '已启用' : '未启用',
                      ),
                    ),
                    h(
                      'div',
                      { className: 'tfa-xs tfa-muted' },
                      '开启后，2FA 密钥会先用独立二次口令通过 scrypt + AES-256-GCM 加密，再经由凭据中心加密上传，防止密码库与 2FA 种子共用单一口令。',
                    ),
                    cloudSync.encryptionMode === 'double-encrypted'
                      ? h(
                          'div',
                          { className: 'tfa-field' },
                          h('label', { className: 'tfa-label' }, cloudSync.hasSecondaryPassphraseInMemory ? '当前 2FA 二次口令（本机已解锁，修改或关闭时可留空）' : '当前 2FA 二次口令 *'),
                          h('input', {
                            type: 'password',
                            className: 'tfa-input',
                            placeholder: '输入当前二次口令',
                            value: secCurPass,
                            onChange: (e) => setSecCurPass(e.target.value),
                          }),
                        )
                      : null,
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, cloudSync.encryptionMode === 'double-encrypted' ? '新 2FA 二次口令（至少 8 位）' : '设置 2FA 独立二次口令（至少 8 位）'),
                      h(
                        'div',
                        { className: 'tfa-input-row' },
                        h('input', {
                          type: 'password',
                          className: 'tfa-input',
                          minLength: 8,
                          placeholder: '建议与凭据中心仓库口令不同',
                          value: secNewPass,
                          onChange: (e) => setSecNewPass(e.target.value),
                        }),
                        h(
                          'button',
                          { type: 'button', className: 'tfa-btn tfa-btn-xs', onClick: handleGenerateSecPass },
                          '随机生成',
                        ),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '确认二次口令'),
                      h('input', {
                        type: 'password',
                        className: 'tfa-input',
                        minLength: 8,
                        placeholder: '再次输入二次口令',
                        value: secConfirmPass,
                        onChange: (e) => setSecConfirmPass(e.target.value),
                      }),
                    ),
                    h(
                      'label',
                      { className: 'tfa-check-row' },
                      h('input', {
                        type: 'checkbox',
                        checked: secRemember,
                        onChange: (e) => setSecRemember(e.target.checked),
                      }),
                      '在本机 0600 封装记住此二次口令（新电脑仍需输入一次解锁）',
                    ),
                    h(
                      'div',
                      { className: 'tfa-actions' },
                      h(
                        'button',
                        { type: 'submit', className: 'tfa-btn tfa-btn-primary tfa-btn-sm', disabled: cloudBusy || !secNewPass },
                        cloudSync.encryptionMode === 'double-encrypted' ? '轮换二次口令并推送' : '启用双层加密并同步',
                      ),
                      cloudSync.encryptionMode === 'double-encrypted'
                        ? h(
                            'button',
                            {
                              type: 'button',
                              className: 'tfa-btn tfa-btn-sm tfa-btn-danger',
                              disabled: cloudBusy,
                              onClick: handleSwitchToAuthShared,
                            },
                            '关闭二次口令',
                          )
                        : null,
                      cloudSync.hasSavedSecondaryPassphrase
                        ? h(
                            'button',
                            {
                              type: 'button',
                              className: 'tfa-btn tfa-btn-xs tfa-btn-ghost',
                              disabled: cloudBusy,
                              onClick: handleForgetSecPass,
                            },
                            '忘记本机记住的口令',
                          )
                        : null,
                    ),
                  ),
                ),
              ),

              h(
                'div',
                { className: 'tfa-grid-2' },
                h(
                  'div',
                  { className: 'tfa-card tfa-stack' },
                  h('h2', { className: 'tfa-card-title' }, '运行策略与隐私控制'),
                h(
                  'div',
                  null,
                  h(
                    'div',
                    { className: 'tfa-setting-row' },
                    h(
                      'div',
                      { className: 'tfa-setting-info' },
                      h('span', { className: 'tfa-strong' }, '显示下一周期验证码预览'),
                      h('span', { className: 'tfa-xs tfa-muted' }, '在当前 TOTP 下方提前展示下一窗口验证码，避免临近切换手忙脚乱'),
                    ),
                    h(Switch, {
                      checked: Boolean(policy.showNextCode),
                      label: '显示下一周期验证码预览',
                      onChange: (v) => void handlePolicyChange({ showNextCode: v }),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'tfa-setting-row' },
                    h(
                      'div',
                      { className: 'tfa-setting-info' },
                      h('span', { className: 'tfa-strong' }, '默认开启隐私防窥遮罩'),
                      h('span', { className: 'tfa-xs tfa-muted' }, '打开面板时默认模糊显示动态验证码，悬停或点击后可见'),
                    ),
                    h(Switch, {
                      checked: Boolean(policy.blurCodesByDefault),
                      label: '默认开启隐私防窥遮罩',
                      onChange: (v) => void handlePolicyChange({ blurCodesByDefault: v }),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'tfa-setting-row' },
                    h(
                      'div',
                      { className: 'tfa-setting-info' },
                      h('span', { className: 'tfa-strong' }, '允许 Agent 通过 wgq2fa 服务读取动态码'),
                      h('span', { className: 'tfa-xs tfa-muted' }, '默认关闭（安全 fail-closed），开启后仍受单条目插件白名单与审计日志约束'),
                    ),
                    h(Switch, {
                      checked: Boolean(policy.allowAgentGenerate),
                      label: '允许 Agent 读取动态码',
                      onChange: (v) => void handlePolicyChange({ allowAgentGenerate: v }),
                    }),
                  ),
                  h(
                    'div',
                    { className: 'tfa-setting-row' },
                    h(
                      'div',
                      { className: 'tfa-setting-info' },
                      h('span', { className: 'tfa-strong' }, '空闲自动锁定（分钟）'),
                      h('span', { className: 'tfa-xs tfa-muted' }, '设为 0 表示不自动锁定；设为正整数则在空闲超时后自动清零内存密钥'),
                    ),
                    h('input', {
                      type: 'number',
                      min: 0,
                      max: 1440,
                      className: 'tfa-input tfa-mono tfa-num-input',
                      value: String(policy.autoLockMinutes ?? 0),
                      onChange: (e) => void handlePolicyChange({ autoLockMinutes: Number(e.target.value) || 0 }),
                    }),
                  ),
                ),
                h(
                  'div',
                  { className: 'tfa-subcard tfa-xs tfa-muted' },
                  h('div', { className: 'tfa-strong' }, '本地密文库路径'),
                  h('div', { className: 'tfa-mono tfa-break' }, status.vaultPath || '~/.dsh-2fa/vault.enc.json'),
                ),
              ),

              h(
                'form',
                { className: 'tfa-card tfa-stack', onSubmit: handleSavePassphrase },
                h(
                  'div',
                  { className: 'tfa-row tfa-between' },
                  h('h2', { className: 'tfa-card-title' }, '保险库加密保护模式'),
                  h(
                    'span',
                    { className: `tfa-badge ${status.protectionMode === 'passphrase' ? 'tfa-badge-purple' : 'tfa-badge-ok'}` },
                    status.protectionMode === 'passphrase' ? '已开启主口令保护' : '本地自动封装模式',
                  ),
                ),
                h(
                  'div',
                  { className: 'tfa-xs tfa-muted' },
                  '默认采用本机 0600 密钥自动封装（免登录直入）。若多人共用电脑或希望每次解锁单独验证，可设置主加密口令（scrypt N=65536 + AES-256-GCM）。',
                ),
                status.protectionMode === 'passphrase'
                  ? h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '当前主口令 *'),
                      h('input', {
                        type: 'password',
                        className: 'tfa-input',
                        required: true,
                        value: curPass,
                        onChange: (e) => setCurPass(e.target.value),
                      }),
                    )
                  : null,
                h(
                  'div',
                  { className: 'tfa-field' },
                  h('label', { className: 'tfa-label' }, status.protectionMode === 'passphrase' ? '新主口令（至少 8 位）' : '设置主加密口令（至少 8 位）'),
                  h('input', {
                    type: 'password',
                    className: 'tfa-input',
                    minLength: 8,
                    placeholder: '输入强加密口令',
                    value: newPass,
                    onChange: (e) => setNewPass(e.target.value),
                  }),
                ),
                h(
                  'div',
                  { className: 'tfa-field' },
                  h('label', { className: 'tfa-label' }, '确认主口令'),
                  h('input', {
                    type: 'password',
                    className: 'tfa-input',
                    minLength: 8,
                    placeholder: '再次输入主口令',
                    value: confirmPass,
                    onChange: (e) => setConfirmPass(e.target.value),
                  }),
                ),
                h(
                  'div',
                  { className: 'tfa-actions' },
                  h(
                    'button',
                    { type: 'submit', className: 'tfa-btn tfa-btn-primary', disabled: busy || !newPass },
                    status.protectionMode === 'passphrase' ? '修改主口令' : '启用主口令保护',
                  ),
                  status.protectionMode === 'passphrase'
                    ? h(
                        'button',
                        {
                          type: 'button',
                          className: 'tfa-btn tfa-btn-danger',
                          disabled: busy || !curPass,
                          onClick: handleClearPassphrase,
                        },
                        '取消主口令并切回免登录封装',
                      )
                    : null,
                ),
              ),
              ),
            )
          : null,

        // TAB 4: Audit Log
        tab === 'audit'
          ? h(
              'div',
              { className: 'tfa-card tfa-stack' },
              h(
                'div',
                { className: 'tfa-card-head' },
                h(
                  'div',
                  null,
                  h('h2', { className: 'tfa-card-title' }, '安全审计日志'),
                  h('div', { className: 'tfa-xs tfa-muted' }, '全量记录令牌变更、敏感查看、备份导入与跨插件取码请求（永不记录原始密钥与验证码）。'),
                ),
                h(
                  'button',
                  { type: 'button', className: 'tfa-btn tfa-btn-xs tfa-btn-danger', disabled: audit.length === 0, onClick: handleClearAudit },
                  '清空日志',
                ),
              ),
              audit.length === 0
                ? h('div', { className: 'tfa-empty' }, '暂无审计日志记录')
                : h(
                    'div',
                    { className: 'tfa-table-wrap tfa-scroll-table' },
                    h(
                      'table',
                      { className: 'tfa-table' },
                      h(
                        'thead',
                        null,
                        h('tr', null, h('th', null, '时间'), h('th', null, '操作'), h('th', null, '目标条目'), h('th', null, '来源/调用方'), h('th', null, '结果')),
                      ),
                      h(
                        'tbody',
                        null,
                        audit.map((row, idx) =>
                          h(
                            'tr',
                            { key: `${row.ts}-${idx}` },
                            h('td', { className: 'tfa-mono tfa-xs' }, formatTime(row.ts)),
                            h('td', { className: 'tfa-mono' }, row.action),
                            h('td', null, row.entryLabel || row.purpose || '-'),
                            h('td', { className: 'tfa-xs tfa-muted' }, `${row.origin} · ${row.consumer}`),
                            h(
                              'td',
                              null,
                              row.ok
                                ? h('span', { className: 'tfa-badge tfa-badge-ok' }, '成功')
                                : h('span', { className: 'tfa-badge tfa-badge-err' }, row.errorCode || '拒绝'),
                            ),
                          ),
                        ),
                      ),
                    ),
                  ),
            )
          : null,

        // MODAL 1: Add / Edit Entry
        entryModal
          ? h(
              'div',
              { className: 'tfa-modal-mask', onClick: (e) => e.target === e.currentTarget && setEntryModal(null) },
              h(
                'form',
                { className: 'tfa-modal is-wide', onSubmit: handleSaveEntry },
                h(
                  'div',
                  { className: 'tfa-modal-head' },
                  h('h3', { className: 'tfa-card-title' }, entryModal.id ? '编辑 2FA 令牌' : '新增 2FA 令牌'),
                  h('button', { type: 'button', className: 'tfa-btn tfa-btn-ghost tfa-btn-xs', onClick: () => setEntryModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'tfa-modal-body tfa-stack' },
                  !entryModal.id
                    ? h(
                        'div',
                        { className: 'tfa-stack' },
                        h(
                          'div',
                          {
                            className: `tfa-qr-drop${modalDragOver ? ' is-dragover' : ''}`,
                            onDragOver: (e) => { e.preventDefault(); setModalDragOver(true); },
                            onDragLeave: () => setModalDragOver(false),
                            onDrop: (e) => {
                              e.preventDefault();
                              setModalDragOver(false);
                              void handleModalQrFiles(e.dataTransfer?.files);
                            },
                          },
                          h(
                            'div',
                            { className: 'tfa-qr-drop-info' },
                            h('span', { className: 'tfa-strong' }, qrDecoding ? '正在识别二维码...' : '二维码图片快捷录入（上传 / 拖拽 / Ctrl+V 粘贴截图）'),
                            h('span', { className: 'tfa-xs tfa-muted' }, '纯本机解析 PNG/JPG/WebP 二维码，识别后自动填充下方全部字段；Google 迁移码含多条时将自动跳转批量导入。'),
                          ),
                          h(
                            'div',
                            { className: 'tfa-actions' },
                            h('input', {
                              ref: modalQrInputRef,
                              type: 'file',
                              accept: 'image/*',
                              className: 'tfa-file-hidden',
                              onChange: (e) => void handleModalQrFiles(e.target.files),
                            }),
                            h(
                              'button',
                              {
                                type: 'button',
                                className: 'tfa-btn tfa-btn-primary tfa-btn-sm',
                                disabled: qrDecoding || busy,
                                onClick: () => modalQrInputRef.current && modalQrInputRef.current.click(),
                              },
                              qrDecoding ? '识别中...' : '上传二维码图片',
                            ),
                          ),
                        ),
                        h(
                          'div',
                          { className: 'tfa-subcard tfa-field' },
                          h('label', { className: 'tfa-label' }, '或粘贴 otpauth:// URI（可选，粘贴后自动识别下方字段）'),
                          h(
                            'div',
                            { className: 'tfa-input-row' },
                            h('input', {
                              className: 'tfa-input tfa-mono',
                              placeholder: 'otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub',
                              value: entryModal.uri,
                              onChange: (e) => {
                                const nextUri = e.target.value;
                                const parsed = parseClientOtpAuthUri(nextUri);
                                if (parsed) {
                                  setEntryModal((m) => ({ ...m, uri: nextUri, ...parsed }));
                                } else {
                                  setEntryModal((m) => ({ ...m, uri: nextUri }));
                                }
                              },
                            }),
                          ),
                        ),
                      )
                    : null,
                  h(
                    'div',
                    { className: 'tfa-grid-2' },
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '发行方 / 服务名称 *'),
                      h('input', {
                        className: 'tfa-input',
                        required: true,
                        placeholder: '如：GitHub、Cloudflare、AWS',
                        value: entryModal.issuer,
                        onChange: (e) => setEntryModal((m) => ({ ...m, issuer: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '账号 / 邮箱 *'),
                      h('input', {
                        className: 'tfa-input',
                        required: true,
                        placeholder: '如：alice@example.com',
                        value: entryModal.account,
                        onChange: (e) => setEntryModal((m) => ({ ...m, account: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field tfa-field-full' },
                      h('label', { className: 'tfa-label' }, entryModal.id ? 'Base32 密钥（已安全加密保存，留空则不修改）' : 'Base32 密钥 *'),
                      h('input', {
                        className: 'tfa-input tfa-mono',
                        required: !entryModal.id && !entryModal.uri.trim(),
                        placeholder: '如：JBSWY3DPEHPK3PXP（自动忽略空格和大小写）',
                        value: entryModal.secret,
                        onChange: (e) => setEntryModal((m) => ({ ...m, secret: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '令牌类型'),
                      h(
                        'select',
                        {
                          className: 'tfa-select',
                          value: entryModal.type,
                          onChange: (e) => {
                            const nextType = e.target.value;
                            setEntryModal((m) => ({
                              ...m,
                              type: nextType,
                              digits: nextType === 'steam' ? '5' : (m.digits === '5' ? '6' : m.digits),
                              algorithm: nextType === 'steam' ? 'SHA1' : m.algorithm,
                            }));
                          },
                        },
                        h('option', { value: 'totp' }, 'TOTP（基于时间，最常用）'),
                        h('option', { value: 'hotp' }, 'HOTP（基于计数器）'),
                        h('option', { value: 'steam' }, 'Steam Guard（5位字母数字）'),
                      ),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '分组'),
                      h(
                        'select',
                        {
                          className: 'tfa-select',
                          value: entryModal.group,
                          onChange: (e) => setEntryModal((m) => ({ ...m, group: e.target.value })),
                        },
                        GROUP_PRESETS.map((g) => h('option', { key: g, value: g }, g)),
                      ),
                    ),
                    entryModal.type !== 'steam'
                      ? h(
                          'div',
                          { className: 'tfa-field' },
                          h('label', { className: 'tfa-label' }, '哈希算法'),
                          h(
                            'select',
                            {
                              className: 'tfa-select',
                              value: entryModal.algorithm,
                              onChange: (e) => setEntryModal((m) => ({ ...m, algorithm: e.target.value })),
                            },
                            h('option', { value: 'SHA1' }, 'SHA1（默认）'),
                            h('option', { value: 'SHA256' }, 'SHA256'),
                            h('option', { value: 'SHA512' }, 'SHA512'),
                          ),
                        )
                      : null,
                    entryModal.type !== 'steam'
                      ? h(
                          'div',
                          { className: 'tfa-field' },
                          h('label', { className: 'tfa-label' }, '验证码位数'),
                          h(
                            'select',
                            {
                              className: 'tfa-select',
                              value: entryModal.digits,
                              onChange: (e) => setEntryModal((m) => ({ ...m, digits: e.target.value })),
                            },
                            h('option', { value: '6' }, '6 位（默认）'),
                            h('option', { value: '7' }, '7 位'),
                            h('option', { value: '8' }, '8 位'),
                          ),
                        )
                      : null,
                    entryModal.type === 'totp'
                      ? h(
                          'div',
                          { className: 'tfa-field' },
                          h('label', { className: 'tfa-label' }, '刷新周期（秒）'),
                          h('input', {
                            type: 'number',
                            min: 5,
                            max: 300,
                            className: 'tfa-input tfa-mono',
                            value: entryModal.period,
                            onChange: (e) => setEntryModal((m) => ({ ...m, period: e.target.value })),
                          }),
                        )
                      : null,
                    entryModal.type === 'hotp'
                      ? h(
                          'div',
                          { className: 'tfa-field' },
                          h('label', { className: 'tfa-label' }, '当前计数器'),
                          h('input', {
                            type: 'number',
                            min: 0,
                            className: 'tfa-input tfa-mono',
                            value: entryModal.counter,
                            onChange: (e) => setEntryModal((m) => ({ ...m, counter: e.target.value })),
                          }),
                        )
                      : null,
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '标签（逗号分隔）'),
                      h('input', {
                        className: 'tfa-input',
                        placeholder: 'prod, root, 团队共用',
                        value: entryModal.tags,
                        onChange: (e) => setEntryModal((m) => ({ ...m, tags: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field' },
                      h('label', { className: 'tfa-label' }, '允许消费插件白名单（留空开放）'),
                      h('input', {
                        className: 'tfa-input tfa-mono',
                        placeholder: '@wgq/dsh-github',
                        value: entryModal.allowedConsumers,
                        onChange: (e) => setEntryModal((m) => ({ ...m, allowedConsumers: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field tfa-field-full' },
                      h(
                        'div',
                        { className: 'tfa-row tfa-between' },
                        h(
                          'label',
                          { className: 'tfa-label' },
                          entryModal.id && entryModal.recoverySummary?.total
                            ? `恢复码（当前已保存 ${entryModal.recoverySummary.total} 条，留空保持不变，填写则覆盖）`
                            : '备用恢复码（可选，每行一条）',
                        ),
                        entryModal.id && entryModal.recoverySummary?.total
                          ? h(
                              'label',
                              { className: 'tfa-check-row' },
                              h('input', {
                                type: 'checkbox',
                                checked: entryModal.clearRecoveryCodes,
                                onChange: (e) => setEntryModal((m) => ({ ...m, clearRecoveryCodes: e.target.checked })),
                              }),
                              '清空恢复码',
                            )
                          : null,
                      ),
                      h('textarea', {
                        className: 'tfa-textarea tfa-mono',
                        rows: 3,
                        disabled: entryModal.clearRecoveryCodes,
                        placeholder: 'ABCD-1234\nEFGH-5678',
                        value: entryModal.recoveryCodesText,
                        onChange: (e) => setEntryModal((m) => ({ ...m, recoveryCodesText: e.target.value })),
                      }),
                    ),
                    h(
                      'div',
                      { className: 'tfa-field tfa-field-full' },
                      h('label', { className: 'tfa-label' }, '备注'),
                      h('input', {
                        className: 'tfa-input',
                        placeholder: '补充说明，如绑定的手机号或账号用途',
                        value: entryModal.note,
                        onChange: (e) => setEntryModal((m) => ({ ...m, note: e.target.value })),
                      }),
                    ),
                  ),
                  h(
                    'label',
                    { className: 'tfa-check-row' },
                    h('input', {
                      type: 'checkbox',
                      checked: entryModal.favorite,
                      onChange: (e) => setEntryModal((m) => ({ ...m, favorite: e.target.checked })),
                    }),
                    '置顶该令牌（星标排在列表最前）',
                  ),
                  h(
                    'div',
                    { className: 'tfa-modal-foot' },
                    h('button', { type: 'button', className: 'tfa-btn', onClick: () => setEntryModal(null) }, '取消'),
                    h('button', { type: 'submit', className: 'tfa-btn tfa-btn-primary', disabled: busy }, busy ? '保存中...' : '保存'),
                  ),
                ),
              ),
            )
          : null,

        // MODAL 2: Verify / Recovery Codes / Migration URI Reveal
        inspectModal
          ? h(
              'div',
              { className: 'tfa-modal-mask', onClick: (e) => e.target === e.currentTarget && setInspectModal(null) },
              h(
                'div',
                { className: 'tfa-modal' },
                h(
                  'div',
                  { className: 'tfa-modal-head' },
                  h(
                    'div',
                    null,
                    h(
                      'h3',
                      { className: 'tfa-card-title' },
                      inspectModal.mode === 'verify'
                        ? `校验验证码 · ${inspectModal.entry.issuer}`
                        : inspectModal.mode === 'recovery'
                          ? `备用恢复码 · ${inspectModal.entry.issuer}`
                          : `迁移导出 URI · ${inspectModal.entry.issuer}`,
                    ),
                    h('div', { className: 'tfa-xs tfa-muted' }, inspectModal.entry.account),
                  ),
                  h('button', { type: 'button', className: 'tfa-btn tfa-btn-ghost tfa-btn-xs', onClick: () => setInspectModal(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'tfa-modal-body tfa-stack' },
                  inspectModal.loading
                    ? h('div', { className: 'tfa-empty' }, '正在解密敏感信息...')
                    : inspectModal.mode === 'verify'
                      ? h(
                          'form',
                          { className: 'tfa-stack', onSubmit: handleVerifySubmit },
                          h('div', { className: 'tfa-xs tfa-muted' }, '输入其他设备或服务端生成的验证码，检查与本机当前时钟（±1 周期容错）是否一致。'),
                          h(
                            'div',
                            { className: 'tfa-input-row' },
                            h('input', {
                              className: 'tfa-input tfa-mono',
                              autoFocus: true,
                              required: true,
                              placeholder: '输入 6 位或 8 位验证码',
                              value: inspectModal.verifyInput,
                              onChange: (e) => setInspectModal((m) => ({ ...m, verifyInput: e.target.value, verifyResult: null })),
                            }),
                            h('button', { type: 'submit', className: 'tfa-btn tfa-btn-primary' }, '立即校验'),
                          ),
                          inspectModal.verifyResult
                            ? h(
                                'div',
                                { className: `tfa-alert ${inspectModal.verifyResult.valid ? 'tfa-alert-ok' : 'tfa-alert-err'}` },
                                inspectModal.verifyResult.valid
                                  ? `校验通过！（时间步偏移 delta = ${inspectModal.verifyResult.delta}）`
                                  : '校验失败：验证码不匹配，请检查密钥参数或系统时钟同步。',
                              )
                            : null,
                        )
                      : inspectModal.mode === 'recovery'
                        ? h(
                            'div',
                            { className: 'tfa-stack' },
                            h('div', { className: 'tfa-xs tfa-muted' }, '点击复制按钮使用恢复码，点击状态按钮即可标记为已用/未用。本次查看已记录审计日志。'),
                            (inspectModal.revealed?.recoveryCodes || []).length === 0
                              ? h('div', { className: 'tfa-empty' }, '该令牌暂未配置备用恢复码，可在「编辑」中补充。')
                              : h(
                                  'div',
                                  { className: 'tfa-recovery-grid' },
                                  inspectModal.revealed.recoveryCodes.map((rc) =>
                                    h(
                                      'div',
                                      { key: rc.id, className: `tfa-recovery-item${rc.used ? ' is-used' : ''}` },
                                      h('span', { className: 'tfa-mono tfa-sm' }, rc.code),
                                      h(
                                        'div',
                                        { className: 'tfa-actions' },
                                        h(
                                          'button',
                                          {
                                            type: 'button',
                                            className: 'tfa-btn tfa-btn-xs tfa-btn-ghost',
                                            onClick: async () => {
                                              await copyToClipboard(rc.code);
                                              showToast('已复制恢复码');
                                            },
                                          },
                                          '复制',
                                        ),
                                        h(
                                          'button',
                                          {
                                            type: 'button',
                                            className: 'tfa-btn tfa-btn-xs',
                                            onClick: () => void handleToggleRecovery(inspectModal.entry.id, rc.id),
                                          },
                                          rc.used ? '恢复可用' : '标为已用',
                                        ),
                                      ),
                                    ),
                                  ),
                                ),
                          )
                        : h(
                            'div',
                            { className: 'tfa-stack' },
                            h('div', { className: 'tfa-alert tfa-alert-warn' }, '注意：下方包含明文 2FA 密钥与 otpauth:// 迁移链接，请勿在录屏或公开场合展示。本次操作已记入审计日志。'),
                            h(
                              'div',
                              { className: 'tfa-field' },
                              h('label', { className: 'tfa-label' }, '标准 otpauth:// URI'),
                              h('pre', { className: 'tfa-code-pre' }, inspectModal.revealed?.otpauthUri || ''),
                            ),
                            h(
                              'div',
                              { className: 'tfa-field' },
                              h('label', { className: 'tfa-label' }, '规范化 Base32 密钥'),
                              h('pre', { className: 'tfa-code-pre' }, inspectModal.revealed?.secret || ''),
                            ),
                            h(
                              'div',
                              { className: 'tfa-actions' },
                              h(
                                'button',
                                {
                                  type: 'button',
                                  className: 'tfa-btn tfa-btn-primary',
                                  onClick: async () => {
                                    await copyToClipboard(inspectModal.revealed?.otpauthUri || '');
                                    showToast('已复制 otpauth:// URI');
                                  },
                                },
                                '复制 URI',
                              ),
                              h(
                                'button',
                                {
                                  type: 'button',
                                  className: 'tfa-btn',
                                  onClick: async () => {
                                    await copyToClipboard(inspectModal.revealed?.secret || '');
                                    showToast('已复制 Base32 密钥');
                                  },
                                },
                                '复制 Base32 密钥',
                              ),
                            ),
                          ),
                ),
              ),
            )
          : null,

        // MODAL 3: Confirm Delete
        confirmDelete
          ? h(
              'div',
              { className: 'tfa-modal-mask', onClick: (e) => e.target === e.currentTarget && setConfirmDelete(null) },
              h(
                'div',
                { className: 'tfa-modal' },
                h(
                  'div',
                  { className: 'tfa-modal-head' },
                  h('h3', { className: 'tfa-card-title' }, '确认删除 2FA 令牌'),
                  h('button', { type: 'button', className: 'tfa-btn tfa-btn-ghost tfa-btn-xs', onClick: () => setConfirmDelete(null) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'tfa-modal-body tfa-stack' },
                  h(
                    'div',
                    { className: 'tfa-alert tfa-alert-err' },
                    `即将永久删除「${confirmDelete.issuer} (${confirmDelete.account})」及其恢复码。请确认你已在对应服务关闭 2FA 或保留了加密备份！`,
                  ),
                  h(
                    'div',
                    { className: 'tfa-modal-foot' },
                    h('button', { type: 'button', className: 'tfa-btn', onClick: () => setConfirmDelete(null) }, '取消'),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-danger',
                        disabled: busy,
                        onClick: () => void handleDeleteEntry(confirmDelete),
                      },
                      busy ? '删除中...' : '确认删除',
                    ),
                  ),
                ),
              ),
            )
          : null,

        // MODAL 4: Confirm Force Push Cloud Shard
        confirmForcePush
          ? h(
              'div',
              { className: 'tfa-modal-mask', onClick: (e) => e.target === e.currentTarget && setConfirmForcePush(false) },
              h(
                'div',
                { className: 'tfa-modal' },
                h(
                  'div',
                  { className: 'tfa-modal-head' },
                  h('h3', { className: 'tfa-card-title' }, '确认强制覆盖云端 2FA 分片'),
                  h('button', { type: 'button', className: 'tfa-btn tfa-btn-ghost tfa-btn-xs', onClick: () => setConfirmForcePush(false) }, '关闭'),
                ),
                h(
                  'div',
                  { className: 'tfa-modal-body tfa-stack' },
                  h(
                    'div',
                    { className: 'tfa-alert tfa-alert-warn' },
                    `即将以本机当前 ${entries.length} 条令牌直接覆盖远端 ${cloudSync.shardFile}，远端独有的条目将被替换。若需保留双端新增，请改点「立即同步合并」。`,
                  ),
                  h(
                    'div',
                    { className: 'tfa-modal-foot' },
                    h('button', { type: 'button', className: 'tfa-btn', onClick: () => setConfirmForcePush(false) }, '取消'),
                    h(
                      'button',
                      {
                        type: 'button',
                        className: 'tfa-btn tfa-btn-danger',
                        disabled: cloudBusy,
                        onClick: async () => {
                          setConfirmForcePush(false);
                          await handleCloudSync('force-push');
                        },
                      },
                      cloudBusy ? '推送中...' : '确认强制覆盖',
                    ),
                  ),
                ),
              ),
            )
          : null,

        // Floating Toast
        toast
          ? h(
              'div',
              { className: 'tfa-toast' },
              h('span', { className: `tfa-dot ${toast.type === 'err' ? 'is-err' : 'is-ok'}` }),
              h('span', null, toast.text),
            )
          : null,
      );
    }

    function apply(ctx) {
      try {
        ctx.slots.inject('main', () =>
          ctx.slots.register({ name: 'main', key: PANEL_KEY }, TwoFactorWorkbenchPanel),
        );
      } catch (err) {
        console.warn('[wgq-2fa] main panel not registered:', err);
      }
      try {
        ctx.slots.inject('sidebar.panellist', () =>
          ctx.slots.register(
            { name: 'sidebar.panellist', id: PANEL_KEY, order: 26, label: () => PANEL_LABEL },
            SidebarIcon,
          ),
        );
      } catch (err) {
        console.warn('[wgq-2fa] sidebar entry not registered:', err);
      }
      try {
        ctx.slots.inject('plugins.bundle.config', () =>
          ctx.slots.register(
            { name: 'plugins.bundle.config', key: PKG_NAME },
            TwoFactorWorkbenchPanel,
          ),
        );
      } catch (err) {
        console.warn('[wgq-2fa] plugin manager config slot not registered:', err);
      }
      try {
        ctx.slots.inject('plugins.detail.badge', () =>
          ctx.slots.register(
            { name: 'plugins.detail.badge', id: 'wgq-2fa-badge' },
            DetailBadge,
          ),
        );
      } catch (err) {
        console.warn('[wgq-2fa] plugin detail badge not registered:', err);
      }
    }

    return { inject: ['slots'], apply, TwoFactorWorkbenchPanel };
  },
});

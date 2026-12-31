---
name: "ARGUS Global Intelligence Command Center"
description: "Event-centric personal intelligence command center with dual Split-Tone Tactical Studio (machined charcoal command shell + warm architectural stone reading surface) and Obsidian Command Deck (full dark situation room) themes, offline Apache ECharts analytics, and clickable source-bound evidence inspection."
colors:
  primary: "#080B10"
  on-primary: "#E8EEF7"
  accent: "#38BDF8"
  on-accent: "#04101B"
  surface: "#0F141D"
  surface-subtle: "#141C28"
  text-primary: "#E8EEF7"
  text-secondary: "#98A9C2"
  border: "#1D2738"
  danger: "#F43F5E"
  warning: "#F59E0B"
  success: "#34D399"
  info: "#38BDF8"
  shell-bg: "#0D1118"
  shell-elev: "#131A24"
  shell-cta: "#E2B86B"
  stone-canvas: "#ECECE9"
  stone-surface: "#F9F9F7"
  stone-ink: "#181715"
typography:
  display:
    fontFamily: "'IBM Plex Sans', 'Noto Sans CJK SC', 'PingFang SC', 'Microsoft YaHei', sans-serif"
    fontSize: "1.5rem"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.02em"
  heading:
    fontFamily: "'IBM Plex Sans', 'Noto Sans CJK SC', 'PingFang SC', 'Microsoft YaHei', sans-serif"
    fontSize: "1.0625rem"
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: "-0.01em"
  body:
    fontFamily: "'IBM Plex Sans', 'Noto Sans CJK SC', 'PingFang SC', 'Microsoft YaHei', sans-serif"
    fontSize: "0.9375rem"
    fontWeight: 400
    lineHeight: 1.55
  mono:
    fontFamily: "'IBM Plex Mono', 'Noto Sans Mono CJK SC', ui-monospace, monospace"
    fontSize: "0.8125rem"
    fontWeight: 500
    lineHeight: 1.45
rounded:
  sm: "4px"
  md: "8px"
  lg: "10px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "16px"
  lg: "24px"
  xl: "32px"
  section: "28px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.on-accent}"
    rounded: "{rounded.md}"
    padding: "8px 16px"
---

# Design System: ARGUS Global Intelligence Command Center

> **Project-Local Authority**: This `DESIGN.md` governs the ARGUS Personal Global Intelligence System web workbench (`argus/static/`). Co-designed by Gemini + Codex based on live SQLite corpus audits (`724` items: `51` regular signals, `15` Hunter discoveries, `2` webpage baselines, `656` legacy items) and open-source benchmarks (`koala73/worldmonitor`, `OpenCTI-Platform/opencti`, `newsnext/newsnow`, `glanceapp/glance`, `apache/echarts`).

## 1. Brand Positioning & Design Direction
- **Product & Audience**: Personal global intelligence operator monitoring AI frontier labs, coding agents/harnesses, open-source releases, pricing/policy changes, and emerging high-signal sources 24/7.
- **Surface Mode**: `Operate` (with `Read` comfort inside the Evidence Inspector Drawer and Deep Research reader).
- **Creative North Star**: **"Pragmatic Intelligence Desk"** — disciplined tactical clarity inspired by WorldMonitor's calm density and OpenCTI's event-to-evidence pivoting, completely free of sci-fi neon clichés or SaaS marketing bloat.
- **Tone & Restraint**: Every pixel earns its place by answering four decisions within 10 seconds: (1) What changed right now? (2) Why does it matter to my 10 profile directions? (3) What is verified fact vs inference/rumor? (4) What action or radar adjustment should I take next?
- **Primary Action**: One prominent primary button in the top command bar per mode — **`立即采集`** in private operator mode (subtle cyan action button alongside the secondary personal-desk shortcut), and **`登录 · 专属情报台`** in public read-only showcase mode (warm brass-gold in Split-Tone light / cyan in Obsidian dark, where `立即采集` is hidden). All secondary controls use neutral or ghost styling.
- **Information Priorities (Reading Order)**:
  1. Actionable Decision Strip (4 clickable KPIs separating Regular Signals, LLM Deep Analysis, Webpage Sentinel diffs, and Hunter Candidates)
  2. Today's Decision Queue + Credibility × Value Decision Matrix (defaulting to LLM-analyzed signals; clicking any row or dot opens the Right-Hand Evidence Inspector)
  3. 10-Direction Profile Coverage Matrix (blind-spot detection with direct Hunter launch) + Hourly Signal Cadence Timeline + On-Demand Interactive Exploration (Relationship Graph, Conservation Sankey, Source Matrix)
- **Left Out on Purpose**: Unactioned decorative KPI tiles, emoji icons, colored one-sided card border stripes, nested cards, glassmorphism/neon glow effects, multi-week fake trend forecasts on a 34-hour dataset, hunter quality scatter plots (which would collide on identical scores), and unverified multi-source corroboration claims on single-item clusters.
- **Required Content**:
  - 6 workspaces: `态势总览` (Situation Room), `4D 全息` (True 4D Global Spatial-Temporal Intelligence Command Space: default **4D Global Panorama** renders ALL 110+–240+ corpus signals simultaneously in two switchable WebGL 4D projections — **4D Global Astrolabe** with fixed-order domain sectors + explicit zero-hit blind-spot arc, outward piecewise non-linear time rings, fixed score-altitude crystal pillars, and an expanding 4D wavefront ring; and **4D Space-Time Prism** mapping X=domains, Y=score, Z=time with a gliding translucent 4D slice plane — paired with an executive 4-question summary strip, anti-jitter Top-N Chinese callout pins, live hover/candidate HUD, honest 3-tier link encoding, and a dedicated above-the-fold 4D Time Control Console with dual `发布演化 / 采集波次` axes, density sparkline, cumulative/slice modes, and smooth playback; plus seamless lossless drill-down into `焦点剧场` 7-card 3D theater, 0°-flat `三维三翼解剖台`, `三维双实体对照墙`, graceful `<= 980px` flat stack with active 4D timeline, and accessible synchronized `数据表`), `每日简报` (5-Minute Core Briefing Reader + Entity Evolution Timeline), `情报流` (Intelligence Stream), `Hunter 与信源` (Hunter & Active Radar), `记忆与运维` (Memory Q&A, Deep Research, Delivery Settings, Dual-Mode LAN Wi-Fi + Tailscale Mobile QR Pairing & Voice Broadcast, Scheduler, Backup Audits, Outbox & Runs), plus the dedicated `/mobile` Phone Voice Companion PWA.
  - Shared Smart Intent Filter & Saved Lenses bar (`#smartLensBar`) supporting natural-language filtering, custom saved lenses, and 1-click binding of lenses to automatic mobile voice broadcast.
  - Persistent/slide-over Right-Hand Evidence Inspector Drawer showing `why_it_matters`, `Facts` with `[S1..Sn]` status (resolving mapped URLs and honestly flagging missing historical `S2+` maps), `Inferences`, `Rumors`, `Model Judgment`, `Action Items`, `score_breakdown`, source provenance, and `收藏`/`忽略`/`不感兴趣`/`深度研究`/`语音播报`/`查看原文`.
  - 5 independent semantic dimensions in filters/displays: business class (`signal`/`discovery`/`baseline`/`diff`/`legacy`), analysis mode (`llm`/`fallback`/`legacy`), priority (`P0`/`P1`/`P2`), evidence status (`complete`/`partial`/`source_only`), delivery status (`sent`/`suppressed_rate_limit`/`suppressed_dnd`/`pending`/`dead_letter`/`none`).

## 2. Design Tokens
All tokens in the YAML frontmatter map 1:1 to CSS custom properties in `argus/static/styles.css` (`--bg-canvas`, `--bg-surface`, `--bg-subtle`, `--bg-elevated`, `--text-primary`, `--text-secondary`, `--text-muted`, `--border-subtle`, `--border-strong`, `--accent`, `--accent-ink`, `--accent-soft`, `--p0`, `--p1`, `--p2`, `--fact`, `--inference`, `--rumor`, `--judgment`, `--radius-*`, `--space-*`). No hardcoded hex colors in component rules.

## 3. Color System
- **Palette Character**: Dual-mode flagship visual worlds jointly chosen by Gemini + Codex to eliminate sterile cold-white B2B admin templates (`#F3F6FA`/`#FFFFFF`) while avoiding sci-fi neon clichés:
  1. **Split-Tone Tactical Studio (`:root` default / `[data-theme="light"]`)**: Machined charcoal-obsidian top command shell (`#0D1118` / `#141A24`, strictly <= 18% desktop viewport height) paired with a low-glare **Architectural Mineral Stone** analytical surface (`#ECECE9` canvas, `#E4E3DF` recessed filter rail, `#F9F9F7` warm-neutral alabaster panels, `#D7D6CF` hairlines, `#181715` deep ink). Warm brass-gold CTA (`#E2B86B` with `#14110A` ink, contrast > 9.5:1) anchors flagship primary actions in the dark command bar, while editorial cobalt (`#0F4C81`), crimson (`#B91C1C`), ochre (`#9A4D09`), slate-teal (`#1D5B79`), and forest emerald (`#166534`) carry semantic signals on mineral stone.
  2. **Obsidian Command Deck (`[data-theme="dark"]` / `@media (prefers-color-scheme: dark)` when unset, seamless with `4D 全息`)**: Deep calibrated obsidian canvas (`#080B10`), machined charcoal deck (`#0F141D`), subtle surface (`#141C28`), hover (`#1A2434`), selected (`#131F30`), etched borders (`#1D2738` / `#2E3E57`), platinum ink (`#E8EEF7`, contrast > 14:1), secondary (`#98A9C2`, contrast > 7.3:1), instrument cyan (`#38BDF8`) and primary CTA `#0EA5E9` with `#04101B` ink (contrast > 7.5:1), signal crimson P0 (`#FB7185`), amber P1 (`#FBBF24`), steel P2 (`#60A5FA`), emerald verified (`#34D399`).
- **Unified Across Surfaces**: Both `/` (Situation Room & Public Showcase) and `/intel` (Personal Intelligence Desk) share identical Split-Tone Tactical Studio + Obsidian Command Deck token contracts and sync via `localStorage['argus-theme']` + `argus_theme` cookie.
- **Chart Palette (ECharts)**: Shared theme-aware token bridge read from computed CSS variables on init and theme switch (`--chart-plot-bg`, `--chart-zone-fill`, `--chart-zone-border`, `--chart-dot-halo`, `--chart-callout-*`, `--chart-grid`, `--chart-axis`, `--chart-text`). Decision Matrix applies deterministic `item_id`-hashed bee-swarm micro-jitter (`<= ±0.016`) on discrete credibility bands while preserving exact raw credibility in tooltips and synchronized accessible data tables.

## 4. Typography & Hierarchy
- **Font Pairing**: Self-hosted `IBM Plex Sans` (`argus/static/fonts/`) paired with system CJK `'Noto Sans CJK SC', 'PingFang SC', 'Microsoft YaHei', sans-serif` for all UI headings, controls, labels, and prose; self-hosted `IBM Plex Mono` strictly reserved for timestamps, scores, IDs, hashes, and tabular numeric metrics (`font-variant-numeric: tabular-nums`).
- **Fixed `rem` Scale (Operate Mode)**:
  - `h1` (Workspace Title): `1.5rem` (24px), weight `600`, tracking `-0.02em`
  - `h2` (Panel Heading): `1.0625rem` (17px), weight `600`, tracking `-0.01em`
  - `h3` (Sub-section / Drawer Section): `0.9375rem` (15px), weight `600`
  - Body prose: `0.9375rem` (15px), line-height `1.55`, max prose measure `68ch`
  - Compact meta / table cell: `0.8125rem` (13px), line-height `1.45`
- **No heading level skips**: Every active view maintains `h1` -> `h2` -> `h3`.

## 5. Spacing, Layout & State Contracts
- **Layout:** `sticky-topbar-shell` + `scroll-body-shell` (4D Cockpit). Standard analytical workspaces (`态势总览`, `每日简报`, `情报流`, `Hunter 与信源`, `记忆与运维`) use a `56px` sticky header + fluid `max-width: 1920px` workspace container where the document owns main vertical scroll (Right-Hand Evidence Inspector Drawer `500px` fixed slide-over owns its own internal vertical scroll with `min-height: 0`; Decision Queue and Matrix sit in a 2-column `1.38fr 1fr` desktop grid collapsing to 1 column below `1120px`). In **`4D 全息` (`body.is-workspace-holo`, desktop `>= 981px` and `min-height: 680px`)**, the shell switches to a full-bleed `100dvh` viewport-locked `scroll-body-shell` (`max-width: none`, `14px` edge gutters, compact single-line telemetry bar + unified 2-band spatial command header, uncapped flex-filling `.spatial-stage`, and a docked collapsible Right-Hand 4D Tactical Signal Rail `clamp(320px, 23vw, 410px)` at `>= 1280px` whose `.spatial-rail-list` owns internal vertical scroll via `min-height: 0; overflow-y: auto`; table mode and `<= 980px` gracefully release the `100dvh` lock back to document scroll).
- **Proximity Rules**: Space above section/panel headers (`24px`–`28px`) >= `1.5x` space below (`12px`–`16px`); gap between major panels (`16px`–`20px`) >= `2x` gap inside tight meta clusters (`6px`–`8px`).
- **Elevation Strategy**: Flat tonal layering (`--bg-canvas` -> `--bg-surface` -> `--bg-subtle`) with crisp `1px` neutral hairline borders; drawer overlay uses a single soft directional shadow (`-12px 0 32px rgba(0,0,0,0.28)`). Never nest bordered cards inside bordered cards.

### Reachable State Table (H12–H19)

| State & Trigger | User Sees | Next Action | Requests Running | Must Not Show / Run | Leaves By |
|---|---|---|---|---|---|
| Initial Unknown (`loading`) | Structural skeleton rows + chart placeholder frames | None | `GET /api/analytics/overview`, `GET /api/items`, `GET /api/profile` | Zero counts `0`, "暂无数据", stale data | All initial reads settle |
| Initial Read Failed (`error`) | Inline cause banner beside affected region | `重试` button | None until retry | Fake empty state or silent zero metrics | Retry succeeds |
| Filtered Empty (`empty`) | Explains active filter criteria + why 0 rows matched | `重置筛选` or `扩大范围到含 Hunter/全库` | None | Error alert or retry spinner | Filter reset / scope change |
| Populated (`loaded`) | KPI strip, Decision Queue, Charts, Sentinel | Inspect event, cross-filter, or `立即采集` | None | Loading skeletons or stale errors | Filter, click, or action |
| Drawer Loading (`item_pending`) | Immediate header preview from list item + skeleton evidence blocks | Close (`Esc`) | `GET /api/items/{id}` (request-token guarded) | Previous item's facts mixed with new title | Response matches active `item_id` |
| Mutation In-Flight (`saving`) | Fixed-width button shows inline spinner, handler locked against double-submit | Wait (bounded timeout) | Single `POST` (`collect` / `promote` / `feedback` / `ask` / `hunt`) | Duplicate request or premature success toast | Request settles |
| Mutation Conflict (`already_active`) | Inline notice showing existing active radar source state | Open active source list | None | Re-submitting promotion or fake error | User dismisses |
| Offline / Network Drop | Top status banner indicating local server unreachable | `重新连接` | None | Destructive state reset | Reconnect succeeds |
| Spatial 4D Panorama (`panorama`) | All 110+–240+ corpus signals simultaneously in 4D Global Astrolabe (`radial`) or 4D Space-Time Prism (`prism`, Z=time) with executive 4-question summary strip, all 10 domains (explicitly naming zero-hit blind spots), non-overlapping Top 4–6 Chinese callout pins, live hover/candidate HUD, and dedicated above-the-fold 4D Time Playback & Sparkline Console (`<= 980px` hides WebGL and preserves the 4D timeline + summary + clean opaque card stack) | Orbit 360°, switch Astrolabe / Space-Time Prism, scrub or play 4D time (`发布演化` / `采集波次`, `累计 ≤T` / `时空切片`), hover/click any pillar or callout to fly into 3-Wing Dissection (`Esc` restores exact 4D snapshot), filter entities in-place, or switch to Focal Theater | `GET /api/analytics/holo` | Unlabeled dot-soup, future data leakage during playback, distorted score heights, hidden blind spots, overlapping callouts, or below-fold 4D timeline at `1440×900` | Click pillar/callout to inspect, switch to Focal Theater / Compare / Table |
| Spatial Cockpit Hall (`hall`) | 5 foreground + up to 2 rear Z-depth cluster-deduplicated readable Chinese cards in pixel-locked 120° dark optical 3D theater (`1` Hero + `2` Wing + `2` Lower + `2` Rear) with illuminated floor rings, emitter core, per-card projector pads, vertical optical tethers, and above-the-fold gimbal bar (`<= 980px` hides WebGL and renders a clean opaque flat stack) | Drag to orbit, wheel zoom, switch Sandtable / Corridor, click any card to inspect, click entity/topic pill, type query, or paginate | `GET /api/analytics/holo` | Spinning dot globe, occluded text, clipped footers, mobile WebGL bleed-through, or light-mode glare | User filters, compares, or inspects card |
| Spatial Cockpit Focus (`focus`) | Matching cards reorganized to front arc with removable filter chips + exact hit count (or honest empty state with 1-click reset) | Click card, adjust time window, voice-broadcast, or clear filter | Local instant filter + optional `POST /api/lenses/parse` | Stale pre-filter cards or blank empty canvas | Clear filters or enter inspect/compare |
| Spatial Cockpit Dissect (`inspect`) | 0°-flat center Chinese reading card + Left Wing (cluster/topic evolution) + Right Wing (`[S1..Sn]` live evidence & score breakdown) | Pivot to related card, play voice, push to phone, open drawer, or `Esc` lossless return | `GET /api/items/{id}` (request-token guarded) | Tilted prose, fabricated links, or losing previous filter/page | Press `Esc` or click return |
| Spatial Cockpit Compare (`compare`) | Dual angled Left/Right entity comparison wings with metrics, event cards, and bottom co-mention overlap strip | Switch A/B presets or custom entities, click any card to inspect (`Esc` returns to compare) | Local entity matcher over live SQLite corpus | Fabricated overlap claims or mismatched side metrics | Return to Hall or switch intent |

## 6. Component Specifications
- **Buttons**: Minimum `34px` height on desktop, `>= 44px` touch target height on `<= 768px` viewports; fixed `min-width` during loading so layout never shifts; distinct `default`, `hover`, `active`, `focus-visible` (`2px solid var(--accent)`, `2px` offset), and `disabled` states.
- **Navigation**: Single horizontal topbar with semantic `<nav aria-label="主工作区">`, active tab indicated by tonal pill fill + high-contrast text (never a 2px colored underline). On `<= 768px`, wraps cleanly without horizontal overflow and maintains `>= 44px` tap targets.
- **Inputs & Filters**: Native `<input>`, `<select>` with explicit `<label>` or `aria-label`, matching surface tokens, `44px` height on touch viewports.
- **List Rows & Tables**: Clean 1px bottom dividers (`--border-subtle`) instead of stacked bordered boxes; hover tonal shift; selected row marked with tonal highlight (NEVER a colored left border bar). Decision Queue rows use a **de-badged 3-tier typographic hierarchy** (`[Tier tag] + bold headline + tabular score` / `2-line why-it-matters summary` / `single low-noise monospace metadata row` with inline evidence check, concise topic labels, clickable cluster fold indicator, and hover/focus operator triage controls; full match-weight breakdown lives in hover tooltips and the Evidence Inspector Drawer).
- **Telemetry Strip (`#kpiStrip`)**: Seamless horizontal multi-cell architectural readout strip (`gap: 0`, crisp 1px internal vertical dividers, compact height, inline 3-segment proportional P0/P1/P2 bar on cell 1) replacing sparse floating white KPI boxes.
- **Evidence Inspector Drawer**: `<aside role="dialog" aria-modal="true" aria-labelledby="drawerTitle">`, closes on `Esc` or backdrop click, restores focus to the triggering element on close.
- **Chart Panels**: Each chart card has a clear title, honest scope caption, an on-demand `? 评分依据` explainability disclosure (keeping raw formula prose out of the hero header while preserving full operator transparency), chart mode/scope toggles, a linked bottom Active-Node Inspection Dock synced to hover/selection, and an accessible `数据表` toggle rendering an exact synchronized semantic `<table>`.

## 7. Motion & Micro-Interactions
- **Tokens**: `--dur-fast: 140ms`, `--dur-normal: 220ms`, `--ease-out: cubic-bezier(0.2, 0.8, 0.2, 1)`.
- **Rules**: Animate only `transform` and `opacity` (drawer slide, subtle hover states, toast entrance). Zero page-load staggered animations; zero infinite ambient pulses; ECharts Force Graph stops layout settling smoothly so nodes stay stationary for reading. Full `@media (prefers-reduced-motion: reduce)` disable rule.

## 8. Responsive Rules
- **Breakpoints**: `320px` (narrow reflow floor), `390px` (mobile), `768px` (tablet), `1440px` (desktop), `1920px` (wide).
- **Mobile Shell (`<= 768px`)**: On `/`, the sticky top command bar collapses to a compact 2-row shell (`~113px`–`119px` total height down to `320px`: Row 1 holds Brand + Search/Tools Drawer toggle + Language + Theme + single mode-bound Primary CTA; Row 2 holds a single-row horizontally scrollable `.main-nav` workspace rail with scroll-snap and right edge fade mask; secondary controls expand cleanly on tap via `#mobileToolsToggleBtn` and auto-close on navigation, search submit, outside click, or `Esc`). On `/intel`, the sticky topbar collapses to a single `~58px` row (`ARGUS` + Menu toggle + Theme + single Primary CTA) with a collapsible navigation/account tray (`#intelMobileMenuBtn`) and scrollable `100dvh` login modal. Drawers expand full-bleed (`100vw`) with `env(safe-area-inset-*)` padding, `overscroll-behavior: contain`, and background scroll lock (`body.has-open-overlay` / `body.has-open-modal`).
- **Rules**: Zero horizontal overflow down to `320px`; `grid-template-columns: repeat(auto-fit, minmax(min(15rem, 100%), 1fr))` intrinsic grids; `2x2` KPI telemetry grid on `341px`–`1120px` in BOTH private and public showcase modes (collapsing to `1fr` at `<= 340px`); `16px` minimum font-size on mobile inputs/selects/textareas to prevent iOS Safari auto-zoom; `overflow-wrap: anywhere` + `min-width: 0` on all flex/grid children; `>= 44x44px` interactive targets (including citation badges, range scrubbers, and table links) with `>= 8px` spacing and `touch-action: manipulation` on `<= 768px` viewports.

## 9. Accessibility Rules (WCAG 2.2 AA)
- **Contrast**: All body text & placeholders `>= 4.5:1`; large headings, icons, and control borders `>= 3:1` in BOTH Dark and Light themes.
- **Keyboard & Focus**: Full keyboard reachability (`/` focuses search, `↑`/`↓` navigates decision list, `Enter` opens Evidence Drawer, `Esc` closes drawer/search), visible `:focus-visible` ring never clipped by sticky header (`scroll-margin-top: 72px`).
- **Semantics**: Native `<header>`, `<nav>`, `<main>`, `<section>`, `<aside>`, `<button>`, `<a>`, `<table>`; all decorative SVGs marked `aria-hidden="true"`; icon-only buttons carry `aria-label` + `title`; every ECharts visualization has a paired accessible data table view.
- **Browser Surfaces**: Themed `::selection`, `caret-color`, `accent-color`, subtle scrollbars, `text-underline-offset: 3px`, and `font-variant-numeric: tabular-nums`.

## 10. Design Anti-Patterns (Taboos)
- Zero emoji standing in for UI icons (strictly unified `1.5px` stroke inline SVG icon set).
- Zero one-sided colored border stripes (`border-left: 3px solid ...`) on boxes, cards, or list rows.
- Zero kickers/eyebrows above headings; zero nested bordered cards; zero gradient text, neon glows, or decorative blur/glassmorphism.
- Zero `innerHTML` with untrusted API strings or inline `onclick=` attributes; strict CSP `script-src 'self'` with zero external CDN dependencies.
- Zero fabricated charts, zero silent conflation of Hunter discoveries / webpage baselines into urgent breaking intelligence, and zero guessed URLs for missing historical evidence IDs.

## 11. Visual Acceptance Criteria
Accepted ONLY when verified on the live running FastAPI server (`http://127.0.0.1:18520`) with real SQLite data:
- `bun check-draft-guard.ts` and `impeccable detect --json` return zero errors/defects.
- `browser-qa.mjs` passes at `390px`, `768px`, `1440px`, `1920px` in BOTH `dark` and `light` themes with `0` console errors, `0` page errors, `0` failed requests, `0` horizontal overflow, and `0` a11y/touch-target defects.
- Independent read-only `visual-reviewer` subagent approves all fresh multi-viewport PNG screenshots with zero open `[product] [defect]` findings.
- `.venv/bin/pytest -v` passes 100% and Codex independent read-only cross-review returns `PASS`.

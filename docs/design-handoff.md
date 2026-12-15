# Orbyn Compute — UI/UX Design & Icon Handoff

This specification captures the shipped **Orbyn Compute** desktop and web UI (`desktop/src/`) and official icon assets (`desktop/src-tauri/icons/`, `desktop/public/`), aligned with the rest of the Orbyn product lineup (`Orbyn Planner`, `Orbyn Engineering`, `Orbyn Notes`, `Orbyn Recap`) in [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) (`artifacts/compute-designs.html`).

Cross-app engineering docs live in [orbyn-doc](https://github.com/orbyn-dev/orbyn-doc); the Orbyn Compute contract lives in [architecture.md](architecture.md).

---

## 1. App, Tray & Web Icon Assets (`desktop/src-tauri/icons/`, `desktop/public/`)

The official **Orbyn Compute** mark (2×2 compute-cores glyph inside the Orbyn ring with the `#16a34a` / `#4ade80` green `4:30` status dot, synced from `orbyn-designs` `artifacts/compute-designs.html`) is shipped across both Tauri desktop/tray assets and Web Dashboard favicons (and used in the `#boot` splash SVG in `desktop/index.html`):

| File | Format / Dimensions | Usage |
| --- | --- | --- |
| `desktop/src-tauri/icons/32x32.png` | PNG `32x32` RGBA | Small launcher / Linux desktop icon |
| `desktop/src-tauri/icons/128x128.png` | PNG `128x128` RGBA | Standard app icon |
| `desktop/src-tauri/icons/128x128@2x.png` | PNG `256x256` RGBA | HiDPI (`@2x`) app icon |
| `desktop/src-tauri/icons/icon.png` | PNG `512x512` RGBA | High-res master icon (not listed directly in `desktop/src-tauri/tauri.conf.json`) |
| `desktop/src-tauri/icons/icon.icns` | macOS `.icns` | `Orbyn Compute.app` Dock / Finder / DMG bundle icon |
| `desktop/src-tauri/icons/icon.ico` | Windows `.ico` (multi-size, `16x16`–`256x256`) | Windows EXE / installer / taskbar icon |
| `desktop/src-tauri/icons/tray.png` | PNG `32x32` RGBA | Monochrome template menu-bar / system-tray icon (`icon_as_template(true)` on macOS) |
| `desktop/public/favicon.svg` | SVG (`32x32` viewBox) | Adaptive Light/Dark Web Dashboard favicon (`image/svg+xml`) |
| `desktop/public/favicon.ico` | ICO (multi-size) | Fallback browser favicon (`sizes="any"`) |
| `desktop/public/apple-touch-icon.png` | PNG `180x180` RGB | iOS / Safari pinned Web Dashboard icon |

---

## 2. Window Chrome, App Shell & Scroll Contract

Source: `desktop/src-tauri/src/lib.rs`, `desktop/src/App.tsx`, `desktop/src/styles/app.css`.

- **Window dimensions:** Default `1220x800`, minimum `900x600`.
- **macOS overlay titlebar (`:root[data-titlebar="overlay"]`):** `TitleBarStyle::Overlay` with hidden title; traffic lights at `(16, 24)`. `.tb` sits at `height: 44px` (`--sp-44`) with `padding-left: 80px` (`--sp-80`) to clear traffic lights.
- **Locked WKWebView scroll frame:** `html, body, #root { height: 100%; overflow: hidden; overscroll-behavior: none; }` and `.app { position: fixed; inset: 0; overflow: hidden; }`. Scrolling happens strictly inside `.sheet` / `.pad` / split panes (`.split > .r`) with `scrollTop` reset on tab change.
- **Sidebar & collapse toggle:**
  - `.tbi` (`28x28px`, `border-radius: 7px`) toggles sidebar collapse (`⌘\` / `Ctrl+\`).
  - Resizable `.sbrail` (`16px` hit zone, `2px` visual hairline on hover/drag) resizes sidebar between **`180px` and `420px`** (default **`224px`**, double-click or `Home` resets to `224px`, `←`/`→` steps `12px`, persisted in `localStorage`).
  - Sidebar top includes **Quick jump (`⌘K`)** search button (`button.search`) opening `CommandPalette.tsx` (`min(560px, calc(100vw - 32px))`, `max-height: min(520px, 76vh)`, `var(--elevated)` surface, `14px` radius, `36px` inset search input with `1.5px solid var(--t1)` focus ring, grouped `Actions` / `Navigate` / `Settings` / live `Machines` / live `Jobs` sections, and `42px` keycap footer bar with `↑` `↓` Navigate · `Enter` Select · `Esc` Close).
  - Primary nav items: `Fleet`, `This Machine` (Desktop only), `Jobs & Logs`; sticky bottom item: `Settings`.
- **Toast stack & OS notifications:** Bottom-right `.toast-stack` (up to 4 cards, 6s auto-dismiss, `warn` amber border for failures/offline nodes) paired with OS notifications (`emitOsNotification`) controlled in Settings.

---

## 3. Views & Component Inventory

### Overview and scoped dashboard

The [Compute journey](https://github.com/orbyn-dev/orbyn-designs/blob/main/briefs/compute-journey.md) maps to `OverviewView` and `DashboardView`. Overview opens first. Queue counts and recent work refresh independently of navigation. An em dash means unavailable telemetry. Select a failure or running job to open that job in Jobs. A connected client can use existing workers while sharing remains off.

The read-only dashboard offers Overview, Fleet, Jobs and Leave dashboard. Fleet groups role and status counts. Jobs exposes shard progress. Desktop holds the machine settings, evidence and control surfaces. Expiry or denied access returns to Connect and clears protected content.

### `FleetView` (`desktop/src/views/FleetView.tsx`)

- **Top KPI row (`.grid4`):** 4 summary `.stat` cards (`Registered Nodes`, `Ready`, `Free / Max CPU`, `Free / Max RAM`).
- **Node table (`.blk` -> `.table-wrap` -> `.fleet-table`):**
  - Wide (`>= 720px` container): 6-column table (`Device`, `Status` `84px`, `CPU`, `Memory`, `GPU`, `Controls` `286px`) with compact `.row-acts` (`height: 26px`, `gap: 4px`, `12px` text, `13px` icons) so **zero horizontal scrollbar** appears (`overflow-x: hidden`).
  - Compact (`@container (max-width: 719px)`): converts table rows into a 2-column stacked card grid with `data-label` field captions and full-width `Device` and `Controls`.
  - Status cell shows `.pillx` status tone plus optional `Quiet` badge (`amber`) when in quiet hours.
  - Controls column renders `Pause` / `Drain` / opt-in `Shell` (Desktop only when `capabilities.allow_shell = true`) / `Resume` / `Wake` (when offline with `wol_mac_address`) / `Budget`.
- **Inline Remote Budget editor (`.budget-drawer`):** Expands cleanly in a `.drawer-row` below the node row (CPU cores, CPU %, Memory GiB, Max concurrent leases, Politeness mode, Save/Cancel).
- **E2E Remote Shell modal (`desktop/src/components/TerminalDrawer.tsx`):** Modal dialog (`Remote Shell · <Node>`, `max-width: 780px`), `X25519 + XChaCha20` green pill + `Container` / `Process` sandbox pill, dark terminal transcript (`#0d1016` surface, `#e6edf3` ink, capped at 256 KiB), command history (`↑`/`↓`), prompt input, `Ctrl+C`, and explicit `Disconnect`.

### `MachineView` (`desktop/src/views/MachineView.tsx` — Desktop only)

- **Header & inline Rename:** Editable machine display name (`rename-form`) persisted locally and synced to Hub.
- **4 Live Telemetry cards (`.grid4` -> `.tele-card`, sampled every 2s):**
  - `CPU Usage` (utilization %, progress `.meter`, `Sparkline` `accent` tone, free/max core budget)
  - `Memory` (used/total bytes, progress `.meter`, `Sparkline` default tone, free memory budget)
  - `GPU` (device name(s), `Unified` / `Ready` / `%`, `Sparkline` `amber` tone, VRAM or Apple Unified Memory caption)
  - `Active Leases` (active lease count `.pillx` and shard ID summary)
- **Worker consent** — The [Compute journey](https://github.com/orbyn-dev/orbyn-designs/blob/main/briefs/compute-journey.md) starts at Overview → Review sharing and limits. In This Machine, edit a client budget and separately review CPU, memory, disk, sandbox, network, GPU and shell permissions. Editing the draft invalidates confirmation. Show **Enable sharing** only after review. Preserve the draft on failure. Explain immediate Pause and graceful Drain beside the local switch. Settings → About shows a four-flag diagnostic preview with an explicit copy action.
- **Role & Sharing / Service block:** `Share local compute` toggle, `Start daemon on login` (`Toggle` switch controlling OS launchd/systemd/Windows Service registration), Pause / Drain controls.
- **Active Resource Budget sliders & Sandbox:** CPU cores, CPU %, RAM GiB, GPU & VRAM caps, Max concurrent leases (`1..=64`), dedicated CAS storage / min free disk, politeness mode (`dedicated`, `shared`, `idle_only`), container vs process sandbox (note: remote callers can tighten but never exceed local `ceiling`).
- **Quiet Hours & Wake-on-LAN (`.quiet-wol-grid`):** `Enable quiet hours` toggle, `Start Hour` / `End Hour` (`00:00..23:00` selects), optional `Wake-on-LAN MAC` (`AA:BB:CC:DD:EE:FF`), `Save Schedule & WoL`.
- **Local CAS Cache & Active Leases:** Cache utilization + `Prune Cache` (`reclaimed_bytes`), plus active lease fencing table.
- **Cache Layers (`#compute-telemetry-cache-layers`, `.grid3`):** 3 `.tele-card` sparkline cards (`This Machine CAS`, `LAN Peer Cache`, `Hub Cache`) displaying live hit-rate percentages, hit/fetch counts (plus `lan_circuit_opens` status badge when non-zero), rolling `<Sparkline>` trend from `capabilities.cache_tier_stats`, and bytes served/transferred.

### `JobsView` (`desktop/src/views/JobsView.tsx`)

- **Account Queue Bar (`.queue-bar`):** Account queue status pill (`Active` green dot / `Paused` amber dot), `<queued> / <max> queued`, `<used> / <total> slots`, and `Pause Queue` / `Resume Queue` control.
- **2-Pane Master-Detail (`.split`):**
  - Left pane (`.l`): Tracked jobs list (`.job-item`) with short ID, priority badge (`Urgent` amber for `interactive`, neutral `Background` for `background`), status `.pillx`, job kind (`single`/`fanout`/`dag`), and shard completion counter (`done/total shards`).
  - Right pane (`.r`): Job detail header (Cancel / Priority selector), **Source Snapshot** card (`#compute-job-snapshot-lineage`: `from → to` snapshot IDs, delta changed file count, transferred/saved bytes, monochrome `This machine` / `LAN peer` / `Hub` source pills), optional **Bisect Timeline** rail (`#compute-bisect-timeline`: multi-machine commit rail highlighting the first bad commit with `--red` semantic tokens and an advisory `"Suggest revert in Orbyn Engineering ↗"` copy action that never runs `git revert` or pushes), Shard status table (`.shards-table`), **Artifacts** panel (file list, destination path `~/Downloads/orbyn-compute-<id>`, `Download All` with BLAKE3 integrity verification), and **Decrypted Output Logs** (paged `<= 64 KiB` slices, Desktop/CLI only).
- **Run Encrypted Job modal (`Desktop only`):**
  - **6 Workload Presets (`.preset-pills`):** `Rust Test`, `Pytest`, `Vitest`, `Whisper`, `PyTorch GPU`, `llama.cpp`
  - **Command & `sh -c` toggle**, **4 Container Image quick-pills** (`alpine:3.20`, `node:22-alpine`, `python:3.12-slim`, `rust:1.86-slim`), GPU toggle + Min VRAM GiB, Priority, Target Node pin, and Submit.

### `SettingsView` (`desktop/src/views/SettingsView.tsx`)

- **Split Settings Pane (`.split`):** Left nav rail with **`Find a setting`** search filter (`Account`, `Appearance`, `MCP & Agents`, `About`) collapsing to a top wrapped bar under `@media (max-width: 720px)`.
- **`Account`:**
  - *Desktop mode:* Orbyn Engine status (`Signed in` / `Local-only`), segmented **Sign In / Create Account** toggle (OPAQUE `signup` with optional **Invite Code** + `verify-email` code entry & resend flow, or OPAQUE `login`), **60-Second Device Pairing Code** generator with live countdown timer & copyable `orbyn-compute pair` CLI command including `--role client` for a new machine, and Sign Out (`--forget` option).
  - *Device connections (`components/DeviceApprovalPanel.tsx`, desktop only)* — Under Settings → Account, a pending device sees only the methods Engine offers. Status-only codes stay hidden. Keep legacy choices on pre-versioned servers. For an invalid contract, show version guidance and **Check again**. The optional `VITE_COMPUTE_KEY_STATUS=true` note shows verified peers and explains that encrypted object access is unconfirmed. **Check again**, returning to the app and reconnecting refresh the live state. A failed refresh offers a retry and hides stale controls. **Device connections** shows **Approve** and **Deny** for pending peers. Enrolled peers without a verified connection get **Connect encrypted data** only. Compare the six digits on both screens, then confirm on each. Signed pairing alone cannot prove key receipt or enable worker sharing. Reuse the existing card, button, inline note, fingerprint and code styles across Light, Dark and Dim. Sync these states to the Compute Settings design.
  - *Pending desktop email help:* **Email approval link** opens Devices in a trusted browser. **Email an 8-digit code** sends an eight-digit code and submits via **Approve this computer**, which checks the current device with Engine. Show **Device connections** only after Engine confirms enrollment. An older server may leave the device pending. Both sends share a one-minute cooldown. Optional 6-digit SAS pairing from another trusted device remains available when sharing encrypted account keys.
  - *Web mode:* **Sign in with Orbyn** opens Account in the same tab from Fleet, Jobs or Settings → Account on registered origins. **Advanced connection with a session token** keeps the separate manual connection for existing installations. Device approval remains in the desktop app and CLI.
- **`Appearance`:** Theme switcher (`System`, `Light`, `Dark`, `Dim`) + `Dark variant` selector (`Dark` `#000` vs `Dim` `#101010`), plus Desktop/Browser **Notifications** toggle.
- **`MCP & Agents`:** One-click configuration & status detection for **`Claude Desktop`**, **`Cursor`**, **`Windsurf`**, and **`Antigravity`** (Desktop only), plus copyable JSON `Client Config Snippet` for `stdio` / loopback HTTP.
- **`About`:** Version/build details and `Local-Only DeviceRole & Privacy` summary.

### Reusable UI Primitives (`desktop/src/components/`)

- `CommandPalette.tsx`: Grouped `⌘K` command palette (`role="dialog"` + `role="combobox"` input + `role="listbox"` groups) with `Actions`, `Navigate`, `Settings`, and lazily-loaded `Machines`/`Jobs` sections plus keycap shortcut footer.
- `Sparkline.tsx`: `120x28` responsive SVG area+line chart (`default`, `accent`, `amber` tones) with `Collecting samples…` empty state (`< 2` samples).
- `Toggle.tsx`: Accessible `role="switch"` capsule toggle (`.tgl` / `.tgl.on`).
- `TerminalDrawer.tsx`: E2E encrypted remote shell drawer/modal.

---

## 4. Desktop vs Web Dashboard Differences (`runtimeMode`)

Built from the same Vite bundle (`npm --prefix desktop run build:web` -> `desktop/dist/`, served by `compute-hub` via `COMPUTE_WEB_DIST_DIR` or hosted standalone with `COMPUTE_CORS_ORIGINS`):

| Surface / Capability | Desktop (`runtimeMode = "desktop"`) | Web Dashboard (`runtimeMode = "web"`) |
| --- | --- | --- |
| Initial landing tab | `This Machine` | `Fleet` (`This Machine` hidden) |
| Authentication | OPAQUE Sign In / Create Account / Verify Email + OS keychain Ed25519/X25519 keys | Hosted Account sign-in with explicit read-only consent, or advanced manual token. Both stay in memory only. |
| `+ Run Job` & `Shell` | Enabled (opt-in `allow_shell` for Shell) | Hidden (keys never leave Desktop/CLI) |
| Job logs & artifacts | Decrypted & verified locally in Rust | Hidden for read-only access. Manual sessions show the E2E notice card. |
| `MCP & Agents` setup | One-click file setup + snippet | CLI snippet / disabled local file writes |

---

### Hosted Account sign-in and read-only states

`desktop/src/components/AccountLogin.tsx` shows the sign-in action only for production, staging and the registered loopback Hub. Account checks device trust and any required second factor before asking for consent. A cancelled, expired or invalid return shows a retry message. The dashboard stores only the temporary state, S256 verifier, origin and timestamp in tab storage during navigation. It consumes them before exchange and immediately removes the authorization fragment.

`desktop/src/views/DashboardView.tsx` uses the existing theme tokens, queue statistics, cards and **Read only** pill. Fleet shows roles and statuses. Jobs shows recent job states and expandable shard progress. No device identifiers, pairing codes, shell, budget edits, priority changes, queue controls or decrypted materials appear in this view. Quick jump retains navigation without querying native device details.

**Disconnect** clears the grant locally and requests revocation. A failed revocation displays a warning. The Account login remains available. Reload, navigation away, expiry within 15 minutes or a 401 ends the in-memory dashboard session. Start a fresh sign-in to reconnect. Include these states in the next shared design sync.

## 5. Design Tokens (`desktop/src/styles/tokens.css`)

- **Themes (`:root[data-theme="light" | "dark" | "dim"]`):**
  - **Light:** `--bg: #f6f6f6`, `--main: #ffffff`, `--elevated: #ffffff`, `--raise: rgba(0,0,0,0.035)`, `--sel: rgba(0,0,0,0.065)`, `--btn: #111111`, `--btnt: #ffffff`, `--green: #16a34a`, `--amber: #c2710a`, `--amber-text: #8f5004`, `--red: #c22020`, `--blue: #2563eb`.
  - **Dark:** `--bg: #000000`, `--main: #0a0a0a`, `--elevated: #141414`, `--raise: rgba(255,255,255,0.05)`, `--sel: rgba(255,255,255,0.085)`, `--btn: #ffffff`, `--btnt: #000000`, `--green: #4ade80`, `--amber: #fbbf24`, `--red: #f05252`, `--blue: #60a5fa`.
  - **Dim:** `--bg: #101010`, `--main: #161616`, `--elevated: #1c1c1c`, `--raise: rgba(255,255,255,0.04)`, `--sel: rgba(255,255,255,0.08)`, `--btn: #f2f2f2`, `--btnt: #101010`, `--green: hsl(142 62% 56%)`, `--amber: hsl(40 78% 63%)`, `--red: hsl(4 82% 67%)`, `--blue: hsl(214 82% 66%)`.
- **Typography & Scrollbars:** `--sans: "Geist Variable", "Geist", system-ui, ...` and `--mono: "JetBrains Mono", ui-monospace, ...` with `font-variant-ligatures: none` on mono styles and `tabular-nums` on telemetry/KPIs; scale `--fs-10-5` (`10.5px`) through `--fs-22` (`22px`); subtle `6px` thin scrollbars (`--line2` pill thumb on transparent track).
- **Radii & Motion:** `--r-2`..`--r-16`, `--r-pill: 999px`, `--m-fast: 150ms`, `--m-base: 200ms`, `--m-out: cubic-bezier(0.2, 0.8, 0.2, 1)`; honors `@media (prefers-reduced-motion: reduce)`.
- **Responsive breakpoints (`desktop/src/styles/app.css`):**
  - `@container (max-width: 719px)` -> `FleetView` table collapses cleanly into stacked 2-col cards.
  - `@container (max-width: 640px)` -> `.shards-table` switches to stacked shard cards with mobile labels.
  - `@media (max-width: 960px)` -> `.grid4` switches 4-up to 2-up; `.grid3` and `.grid2` switch to 1-up.
  - `@media (max-width: 860px)` -> `.split.jobs-split` switches side-by-side panes to top job selector + full-width job log detail.
  - `@media (max-width: 767px)` -> mobile overlay `.side` drawer (`side-narrow`), `44px` minimum mobile tap targets, wrapped `.split.settings-split` / `.settings-nav-tabs` category pills, and wrapped `.settings-row`.
  - `@media (max-width: 640px)` -> `.srow:not(.srow-toggle)` stacks label above control; `.form-row`, `.modal-box`, `.kv`, `.card-h`, and `.ask` switch to single-column/wrapped layouts.
  - `@media (max-width: 500px)` -> `.grid4` switches to 1-up.

---

## 6. Inline UI SVG Icons (`desktop/src/components/Icon.tsx`)

All inline icons share a **`24x24` `viewBox`**, `1.6px` round-cap/round-join stroke, and `15px` (`.ic`) / `13px` (`.ic.sm`) render sizes:

`cpu`, `laptop`, `term`, `user`, `shield`, `lock`, `key`, `refresh`, `play`, `pause`, `stop`, `trash`, `copy`, `check2`, `ok`, `alert`, `info`, `cloudoff`, `search`, `sliders`, `gear`, `sun`, `moon`, `activity`, `plug`, `files`, `x`, `right`, `down`, `sidebar`, `plus`, `download`.

Sync any newly introduced or refined icons back into [orbyn-designs](https://github.com/orbyn-dev/orbyn-designs) alongside the updated `Orbyn Compute` frame set.

## Jobs execution summary

The Jobs view extends the queue bar in [Compute designs](https://github.com/orbyn-dev/orbyn-designs/blob/c7ed72ed36ac08ff6b87e91bac370ce8c5edbc8e/artifacts/compute-designs.html).
Desktop and manually connected Web sessions show the number of loaded jobs, summed worker time, measured shards,
reused results and shards without timing. The denominator includes summaries still
waiting for detail. The shard table shows execution time, Reused or a dash.
The existing wrapping queue layout, theme tokens and mobile data labels apply.

The [Compute journey](https://github.com/orbyn-dev/orbyn-designs/blob/main/briefs/compute-journey.md) also covers Fleet, queue, failure, evidence and cancellation. Keep sensitive job evidence on desktop. A scoped dashboard shows only grant-visible summaries. Cancellation detaches the local submission and shared work can continue for other subscribers.

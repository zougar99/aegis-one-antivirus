# Aegis One — UI Design System (Baseline)

## Brand
- **Product:** Aegis One
- **Category:** Cybersecurity / Antivirus / Endpoint Protection
- **Tone:** Premium, calm, trustworthy, technical, no fake security claims

## Color Tokens (Dark - current)
| Token | Value | Use |
|---|---|---|
| BG | `#0B111B` | App background |
| BG2 | `#111B28` | Sidebar/header |
| BG3/CARD | `#162231` | Cards/surfaces |
| CARD_ELEVATED | `#1A2940` | Elevated cards |
| ACCENT | `#2DD4BF` | Primary accent/actions |
| BLUE | `#38BDF8` | Secondary accent/info |
| TEXT | `#F1F5F9` | Primary text |
| TEXT2 | `#94A3B8` | Secondary text |
| GREEN | `#22C55E` | Success/active |
| ORANGE | `#F59E0B` | Warning/limited |
| RED | `#EF4444` | Critical/danger |

## Typography
- Primary: Segoe UI (Windows)
- Monospace: Cascadia Mono / Consolas fallback
- Hierarchy: Hero 22/bold, Section 11/bold, UI 10, Small 9

## Components (current Tkinter baseline)
- Sidebar navigation (active state, icon+label)
- Status pill (engine health / limited protection)
- Metric cards / stat pills
- Action cards (scan)
- Data tables (Treeview)
- Log/console panels (ScrolledText)
- Confirmation dialogs for destructive actions
- Empty states: "No threats detected yet" / "No scans yet" in tables/reports

## Navigation IA (current)
Overview, Protection, Scanner, Threats, Quarantine, Performance, Reports, Notifications, Settings

## UX Rules
- Never show "Protection active" without real engine/service status.
- Score must be labeled indicative and explained.
- Destructive actions require confirmation.
- Real backend data only; no fabricated percentages.
- Empty/loading/error states on every data view (in progress).

## Accessibility / i18n (target)
- WCAG AA contrast checks for all text.
- Keyboard focus indicators.
- FR/EN/AR readiness; RTL layout support planned for Qt migration.
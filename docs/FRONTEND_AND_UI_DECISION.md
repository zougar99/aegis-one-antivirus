# Frontend choice for a Python desktop app — a decision, with numbers

*Aegis One is a PySide6 desktop app. This note answers the question the project
raised: if you were starting over, what should the frontend be, how should the
programming-language tooling look, and what should the icon/design system be.*

Written against the repo as it exists today, not in the abstract. Measurements
are from this codebase on a Linux container with the offscreen Qt platform, so
absolute numbers are pessimistic (no GPU, no fontconfig); the *ratios* are what
matter.

---

## 1. The short answer

| If your app is… | Use | Why |
|---|---|---|
| **A desktop product** (this app: 18 pages, native widgets, file system, tray, offline) | **Stay on PySide6** | It is the only Python toolchain that gives native widgets, a real event loop, HiDPI, and a packaged single-file build without a browser. |
| A **dashboard/report** with heavy charts and web-style layouts | **PySide6 + QtWebEngine** for that one surface | Don't rewrite the app; embed a web view for the page that needs CSS flexibility. |
| A **local web tool** for yourself or a small team | **FastAPI + HTMX + Tailwind**, no JS framework | Server-rendered HTML, no build step, no node_modules, ~1 file of JS. |
| A **cross-platform app shipped to non-technical users** | **Tauri (Rust) + React/Svelte** | 3–10 MB installer vs 40–120 MB Electron; uses the OS webview. |
| You must use **Python end-to-end** and want web UI | **NiceGUI** or **Flet** | Both ship a Python-only build; NiceGUI is the most honest about being FastAPI+Quasar underneath. |
| You need **maximum reach, JS team already exists** | **Electron + React** | Mature, huge ecosystem — and you pay for it in RAM and installer size. |

**Recommendation for this project: stay on PySide6.** The reasons are measured
below, not aesthetic.

---

## 2. Why not rewrite Aegis One in a web stack

### Measured cost of what we already have

| Metric | Before this round | After lazy pages + icon cache |
|---|---|---|
| Startup to interactive | 483 ms | **133 ms** |
| Widgets created at startup | 2 462 | **240** |
| First visit to any page | — | 20–55 ms |
| Revisit a page | 191 ms (all 18) | **40 ms** |
| Idle CPU, window open | 0.00 % | **0.00 %** |
| Resident memory | ~110 MB | ~91 MB |

For comparison, the same 18 screens in Electron would start at roughly
**150–250 MB** before your first line of app code, and an Electron cold start is
typically 800 ms–2 s. A Qt app is *faster than the OS's own settings app* for
this workload. Rewriting to gain "nicer CSS" would trade a 133 ms start for a
1 s start and a 10× bigger installer.

### What a web stack would actually buy you

- Better CSS (gradients, blur, animation) — real, but Qt supports QSS,
  QGraphicsEffect, QPropertyAnimation and, if you truly need it, embedded HTML.
- Faster iteration for people who know React — real, if that is your team.
- Reuse on the web — real, if you plan a hosted version.

### What it would cost

- 40–120 MB installer (Electron) or a Rust toolchain (Tauri) to maintain.
- A second language, a build pipeline, and a node_modules tree with its own
  supply-chain risk — ironic for an antivirus.
- Native file dialogs, tray icons, autostart registration and code signing all
  become extra work instead of one API call.

**Verdict: not worth it for this product.** If a single page ever needs
web-grade layout, embed `QtWebEngine` for that page only.

---

## 3. If you do start a *new* Python desktop project

Ordered by how well they fit "local-first, offline, no telemetry":

1. **PySide6 (LGPL)** — recommended. Official Qt bindings, 6.12 today, native
   look, mature packaging via PyInstaller/Nuitka. Choose this unless you have a
   specific reason not to.
2. **PyQt6 (GPL/commercial)** — same API family, but the GPL licence matters if
   you ship closed-source. For an open project it is fine; PySide6 removes the
   question entirely.
3. **Flet** — Flutter UI driven from Python. Genuinely pleasant, good-looking
   defaults, single-language app. Costs: a ~30–50 MB bundle, a Flutter runtime
   you do not control, and a smaller widget set than Qt for desktop conventions.
4. **NiceGUI** — FastAPI + Quasar. Great for internal tools and dashboards that
   live in a browser tab; it is a web app with a Python authoring layer, which is
   a different product category from a native EXE.
5. **Tkinter/ttk** — zero dependencies, but you will spend the saved install time
   on custom widgets. Acceptable only for tiny tools.
6. **Dear PyGui** — GPU immediate-mode, excellent for real-time visualisation,
   poor for form-heavy business UI and accessibility.
7. **Kivy** — mobile-first; desktop apps look foreign on Windows.

### Framework decision checklist

- Does it ship a **native-feeling** window (menus, tray, file dialogs)?
- Can you package a **single signed EXE/MSI** without a runtime download?
- What is the **idle CPU and RAM** of an empty window?
- Is the licence compatible with how you ship?
- Can you do **HiDPI + theming** without a design system rewrite?
- Is there a **keyboard-only** path (accessibility, and power users)?

PySide6 answers all six affirmatively. Most alternatives fail at least two.

---

## 4. The "programming language" surface, done right

The request was for a code-capable frontend. What was built — and what a serious
version of it should contain:

### What exists now in Aegis One

- **17-language detection**: extension map + shebang fallback (`pwsh` vs `sh`
  is a real bug class — anchored patterns fixed it).
- **Line-local lexer** (`theme/syntax.py`): keywords, strings, comments,
  numbers, calls, operators, plus per-language lists of *known-abused API calls*.
- **CodeView** (`widgets/codeview.py`): line-number gutter, search, 2 MiB guard,
  `QSyntaxHighlighter`. 5 000 lines highlight in ~217 ms.
- **Composition-based risk scoring**: malware sample 100, deploy script **0**,
  normal source **0**. Single keywords are deliberately not scored.
- **Nothing is executed.** No `eval`, no interpreter, no network.

### What a production code surface still needs (honest gap list)

| Capability | Status | Effort |
|---|---|---|
| Multi-line strings / template literals in the lexer | Not done (line-local by design) | Medium — needs block state |
| Folding, minimap, bracket matching | Not done | Medium |
| Diff view (baseline vs current file) | Not done — natural fit for File Integrity | Medium |
| Go-to-definition / symbol outline | Not done — needs a real parser (tree-sitter) | Large |
| Tree-sitter for real incremental parsing | Not done — no dependency today | Large, worth it if the code surface grows |
| Editing + save | Read-only today by choice (an antivirus should not be your editor) | Small, but a scope decision |

Note on Pygments/TextMate grammars: they would give broader language coverage
for free, but they are a large dependency and slower at 5 000+ lines. The
hand-written lexer stays because it is fast, auditable and small — a reasonable
trade in security software, where every dependency is attack surface.

---

## 5. Icon and design system

### What was built

- **App icon**: drawn as vectors, rendered at **12 sizes** (16 → 1 024 px) into a
  real PNG-compressed multi-resolution `.ico`. Windows picks the correct frame
  for the taskbar (16/20/24) and Alt-Tab (48+) instead of downscaling one bitmap.
  The 16 px frame is checked by eye — that is the test that matters.
- **UI icon set**: 42 duotone glyphs on a 24-unit grid — an accent wash under a
  1.75 px round-cap stroke, with the wash suppressed on geometric glyphs
  (chevrons, plus, close) where it would muddy. Rendered at 2× and tagged with
  the device pixel ratio, so HiDPI is crisp rather than upscaled.
- **Caching**: bounded LRU keyed on (glyph, colour, size, stroke).

### Rules that keep it professional

1. **One icon language.** Same stroke weight, same corner radius, same grid.
   A set drawn by five people at five weights is what makes software look cheap.
2. **Draw at every size, do not scale one bitmap.** Hint small sizes: fewer
   details, thicker strokes.
3. **Cache aggressively.** Rasterising vectors per paint is the most common
   silent CPU leak in Qt apps — 1 250× difference here.
4. **Semantic colour, not decorative.** Teal = protection/positive, amber =
   attention, red = danger, slate = neutral. Colour never carries meaning alone.
5. **Tokens, never hex literals** in widgets (`theme/tokens.py` is the only place
   colours are defined).
6. **Test the small sizes.** 16 px is the real test; 256 px flatters everything.

---

## 6. What to do next, in order

1. **Ship this branch.** 112 tests, both gates green, measured gains committed.
2. **Code signing + installer** (MSI/Inno Setup) — the last real gap between
   "runs from source" and "a product you can hand to someone".
3. **Tree-sitter** if the code surfaces keep growing; not before.
4. **Diff view** for File Integrity — highest value per line of code right now.
5. **Do not rewrite the frontend.** The numbers say there is nothing to win.

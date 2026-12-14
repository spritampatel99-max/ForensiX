# ForensiX frontend upgrade (2026-12-14)

Goal: make the local viewer (and the Streamlit theme) feel like a real,
polished web product — without adding a JS framework, build step, CDN
fonts, or any network dependency (ForensiX stays local-first/offline).

## GitHub frontend skills consulted

Research pass over current agent-skill repos (methodology only — no code copied):

| Source | What was taken |
|---|---|
| `anthropics/skills` → `frontend-design` | Ground design in the subject; token plan before UI (4–6 named colors, type roles, layout concept); avoid templated defaults; critique pass |
| `nextlevelbuilder/ui-ux-pro-max-skill` | Accessibility-first checklist: 4.5:1 contrast, visible focus, ≥44px targets, labelled inputs, empty/error states |
| `PracticalSwan/agent-skills` → `frontend-design` | Product/dashboard mode: utility-first, scannable, status visibility, restrained chrome; hard gates for keyboard traps/inaccessible controls |
| `dembrandt/dembrandt-skills` | Design tokens as roles (bg/surface/border/text/accent), one spacing scale, consistent radius/depth, component-family consistency |
| `pbakaus/impeccable`, `Leonxlnx/taste-skill`, `vercel-labs/agent-skills` (`web-design-guidelines`), `jakubkrehel/skills` | Polish/audit vocabulary: semantic HTML, focus states, reduced-motion, responsive verification |

## Design thesis

**"Evidence-locker console"** — a dark forensic desk where the vault state
is the hero: verdigris/cyan accent (one accent, spent on navigation state,
links and focus), monospace for evidence numbers and SHA-256 digests,
status pills for verification/priority, and a custody-chain verdict strip
as the signature element on every case page. Palette matches the existing
Streamlit theme so CLI viewer and UI feel like one product.

Tokens (single source in `cli/server.py` `_CSS`, mirrored by
`ui/components/theme.py` CSS variables):

```
--bg:#0b1420  --panel:#101c2b  --panel-2:#142334  --line:#22364b
--text:#dbe7f2  --muted:#93a9c0  --accent:#38bdf8
--green:#4ade80  --amber:#fbbf24  --red:#f87171
type: system sans (UI) + ui-monospace (hashes/ids/numbers)
spacing: 4px scale (4/8/12/16/24/28/36/44 …) · radius: 8px controls / 12px cards
```

## What changed

### Localhost viewer (`cli/server.py`) — full redesign
- App shell: sticky sidebar (brand mark, semantic `<nav>` with
  `aria-current="page"`, labelled search form, read-only note), skip-link,
  `<header>/<main>/<footer>` landmarks, viewport meta, description meta.
- Dashboard: KPI cards (active cases, evidence, verified, mismatched,
  unverified) with tone bars + tabular numerals; mismatch alert banner;
  recent-cases and by-type tables.
- Cases/case/evidence/search/timeline pages: sticky table headers, row
  hover, verification & priority pills, definition-list metadata,
  chain-of-custody VALID/BROKEN banner, grouped metadata cards.
- Empty states everywhere with the exact CLI command to fix the state.
- Responsive: sidebar collapses to a top nav under 860px.
- Accessibility: `:focus-visible` outlines, 44px targets, labelled search
  (`<label for>`), `prefers-reduced-motion` support, `lang`/`viewport`,
  CSP header (`default-src 'self'; style-src 'unsafe-inline'`).
- Security posture unchanged: GET-only, escaped output, loopback-only.

### Streamlit theme (`ui/components/theme.py`)
- `:focus-visible` outlines, selected sidebar-item highlight, tabular
  numerals for KPIs/metrics, styled scrollbars, `::selection`, and a
  `prefers-reduced-motion` block. Existing tokens/components untouched
  (all pages keep working).


### Interactive console (`/console`) — added after user feedback

The server-rendered viewer is read-only, which reads as "missing features"
next to Streamlit. The console (`cli/web/console.html`, served by the same
stdlib server) is a JS single-page app over a JSON API (`cli/server.py`):
Dashboard, Cases → case workspace (evidence vault, custody verdict,
timeline, duplicates, notes), Evidence detail (hashes + metadata),
Search, and a Hashing Lab (file/folder hashing with downloadable manifest).
Write actions — Verify all, Analyze, Re-verify, Generate report — call the
same core functions as the CLI, so custody/audit recording is identical.
Nothing was removed: all 15 Streamlit pages, all CLI commands, and all
previous viewer routes remain intact and tested.

## Verification

- `tests/test_cli_ladder.py` round 9 (×5 reps) now also asserts the
  website shell markers (viewport, skip-link, `aria-current`, KPI cards)
  plus the pre-existing escaping/404/hash assertions.
- Full suite: 100 passed. Live smoke: `forensix serve` +
  Streamlit on 127.0.0.1:8765 / :8501 (headless-Chromium screenshot:
  `screenshots/localhost-viewer.png`).

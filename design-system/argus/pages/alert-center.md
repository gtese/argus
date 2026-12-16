# Alert Center Page Overrides

> **PROJECT:** Argus
> **Page Type:** Security operations triage dashboard
> **Runtime source:** `web/src/AlertCenter.tsx`, `web/src/argus-theme.css`, `web/src/argus-light.css`

This page overrides the generic master examples with an investigation workflow.

## Layout

- Full-width command-center canvas with a compact KPI status strip.
- Category tabs are the primary navigation, followed by status, severity, server, time, and text filters.
- Alert cards preserve evidence context: server, resolved account and source, process, program,
  destination, port, cached IP ownership, and occurrence count.
- Evidence opens in a right-hand drawer. Raw evidence remains read-only and masked according to
  the existing DLP contract.

## Visual hierarchy

- Use white and cool pearl surfaces for normal content.
- Use jade for healthy, monitored, and actionable controls.
- Use coral only for critical/high-risk alerts and destructive actions.
- Use amber for pending, medium-risk, and degraded states.
- Never rely on color alone: every severity and status has a text label.
- Do not add decorative charts or marketing sections; triage speed is the conversion goal.

## Interaction and accessibility

- Filter controls have visible labels and retain their values during pagination.
- Buttons and controls expose keyboard focus with a high-contrast jade ring.
- Evidence drawers must trap focus, close on Escape, and restore focus to the opener.
- Hover only changes color, contrast, or a one-pixel border treatment; it never shifts layout.
- Motion is limited to short color transitions and loading feedback. Reduced-motion is respected.
- At narrow widths, card metadata wraps without horizontal page overflow and actions move under
  the alert body.

## Data density

- Base body text remains at least 12px in the UI, with 10px reserved for compact uppercase
  technical labels and metadata.
- Numeric counters and timestamps use a monospaced tabular face.
- Long process paths, URLs, and IP intelligence strings wrap anywhere inside their evidence cards.

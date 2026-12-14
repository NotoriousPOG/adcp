---
version: "2.0"
name: "AD Control Paths v2"
description: "Active Directory control-path auditing, graph analysis, and remediation workbench."
colors:
  primary: "#E4E4E7"
  on-primary: "#09090B"
  secondary: "#3B82F6"
  on-secondary: "#FFFFFF"
  accent: "#E5A93C"
  on-accent: "#09090B"
  surface: "#09090B"
  surface-panel: "#111215"
  surface-elevated: "#18191E"
  surface-hover: "#202229"
  on-surface: "#F4F4F5"
  on-surface-muted: "#9CA3AF"
  on-surface-subtle: "#828A97"
  border: "#22242C"
  border-strong: "#323540"
  error: "#E5484D"
  on-error: "#FFFFFF"
  warning: "#E5943C"
  success: "#30A46C"
  on-success: "#FFFFFF"
  ring: "#60A5FA"
typography:
  headline-lg:
    fontFamily: "'IBM Plex Sans', system-ui, -apple-system, sans-serif"
    fontSize: 20px
    fontWeight: 600
    lineHeight: 1.3
    letterSpacing: -0.25px
  headline-md:
    fontFamily: "'IBM Plex Sans', system-ui, -apple-system, sans-serif"
    fontSize: 15px
    fontWeight: 600
    lineHeight: 1.35
    letterSpacing: -0.1px
  body-md:
    fontFamily: "'IBM Plex Sans', system-ui, -apple-system, sans-serif"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 1.5
    letterSpacing: 0px
  body-sm:
    fontFamily: "'IBM Plex Sans', system-ui, -apple-system, sans-serif"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: 0px
  label-md:
    fontFamily: "'IBM Plex Sans', system-ui, -apple-system, sans-serif"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: 0px
  mono-sm:
    fontFamily: "'IBM Plex Mono', ui-monospace, SFMono-Regular, monospace"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 1.4
    letterSpacing: 0px
rounded:
  none: 0px
  sm: 3px
  md: 5px
  lg: 8px
  full: 9999px
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  xxl: 32px
components:
  button-primary:
    backgroundColor: "{colors.primary}"
    textColor: "{colors.on-primary}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.md}"
    padding: "8px 14px"
    minHeight: 36px
  button-secondary:
    backgroundColor: "{colors.surface-elevated}"
    textColor: "{colors.on-surface}"
    borderColor: "{colors.border-strong}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.md}"
    padding: "8px 12px"
    minHeight: 36px
  input-field:
    backgroundColor: "{colors.surface}"
    textColor: "{colors.on-surface}"
    borderColor: "{colors.border-strong}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.md}"
    minHeight: 36px
    padding: "6px 10px"
  panel-card:
    backgroundColor: "{colors.surface-panel}"
    borderColor: "{colors.border}"
    rounded: "{rounded.lg}"
    padding: "16px"
  badge-severity:
    typography: "{typography.label-md}"
    rounded: "{rounded.sm}"
    padding: "2px 6px"
---

## Overview

AD Control Paths v2 is modeled after a precision enterprise security engineering console (inspired by Linear, Datadog Security, and BloodHound Enterprise). Rather than decorative cards, saturated accent blocks, or rainbow node palettes, the interface stays calm and neutral in carbon-zinc dark tones so actual directory risk (Tier-0 exposure, critical control edges, and remediation impact) stands out cleanly with zero visual fatigue.

## Colors

All chrome uses strictly neutral carbon/zinc surfaces with zero blue-slate tint:

- `surface` (`#09090B`) is the graph canvas floor and deepest workspace backdrop.
- `surface-panel` (`#111215`) anchors the top bar, left query rail, right inspector, and table frames.
- `surface-elevated` (`#18191E`) and `surface-hover` (`#202229`) mark inputs, active nav items, and hovered rows.
- `border` (`#22242C`) and `border-strong` (`#323540`) provide restrained 1px structural divisions.
- `primary` (`#E4E4E7`) with `on-primary` (`#09090B`) is a crisp high-contrast neutral primary CTA, keeping saturated color strictly reserved for security semantics.
- `accent` (`#E5A93C`) marks Tier-0 assets and domain trust boundaries.
- `error` (`#E5484D`), `warning` (`#E5943C`), and `success` (`#30A46C`) communicate Critical takeover paths, High risk, and Hardened/Saved states.

## Typography

Two precision industrial typefaces separate interface navigation from Active Directory identifiers:

- **IBM Plex Sans** drives headings, navigation, controls, tables, and body copy (`13px` to `15px` with `tabular-nums` for counts and percentages).
- **IBM Plex Mono** is reserved strictly for literal directory identifiers (SIDs, Distinguished Names, AD relation names, filenames, and PowerShell commands).

## Layout

The application uses a single-row 52px top chrome bar on desktop with subtle underline tab indicators rather than boxed button groups. Below `1024px`, navigation compresses cleanly into a secondary bar with slide-over `Queries` and `Inspector` drawers so mobile and tablet screens prioritize the graph canvas with zero horizontal scrolling. Audit & Findings and Remediation Plan views use flat summary metric strips above structured master-detail tables rather than stacked decorative KPI cards.

## Elevation & Depth

Depth comes strictly from tonal stepping (`#09090B` -> `#111215` -> `#18191E`) and 1px hairline borders (`#22242C`), with zero drop shadows, zero gradients, and zero backdrop blur.

## Shapes

Restrained technical geometry (`3px` tags, `5px` controls and inputs, `8px` panels and dialogs) conveys precision software rather than playful consumer UI.

## Components

- **Top Navigation Bar**: Quiet monochrome brand lockup, inline snapshot switcher, underline-active section tabs (`Graph`, `Findings`, `Remediation Plan`), subtle health score indicator, and restrained `Import` / `Export` actions.
- **Graph Canvas**: Unified dark node bodies (`#18191E`) differentiated by subtle geometry and 4 semantic ring colors (Tier-0 Amber `#E5A93C`, Tier-1 Steel `#60A5FA`, Tier-2 Neutral `#71717A`, Misconfigured/Critical `#E5484D`). Structural edges remain quiet zinc (`#52525B`); critical takeover edges carry crisp crimson (`#E5484D`). Edge labels sit cleanly inline on canvas without noisy box borders unless hovered or selected.
- **Findings & Remediation Tables**: Compact summary metric bar above clean, scannable row lists with small semantic status dots (`Critical`, `High`, `Medium`), inline basis citations, and direct `Add to Plan` / `Inspect` actions.
- **Remediation Plan Action Bar**: Activates when fixes are staged, exposing projected exposure/score delta alongside direct `Save Hardened Snapshot`, `PowerShell (.ps1)`, `Runbook (.md)`, `Edited CSV`, and `Edited JSON` actions.

## Do's and Don'ts

- **Do** keep chrome neutral so semantic security colors (amber Tier 0, crimson critical edges, emerald hardened state) carry immediate signal.
- **Do** lead every section directly with its heading; never add eyebrow/kicker text above headings or em-dashes in user-facing copy.
- **Do** honor `prefers-reduced-motion: reduce`, visible keyboard focus rings (`#60A5FA`), labeled inputs, and accessible touch targets on mobile.
- **Don't** use saturated blue/indigo icon tiles, rainbow icon lists, neon node blobs, card-inside-card nesting, gradients, or glass blur.

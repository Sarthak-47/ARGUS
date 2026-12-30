# Argus — product context

> **Provenance:** written from the owner's brief. Assumptions are labelled
> **[assumed]**. The look is described in [DESIGN.md](DESIGN.md).

## What it is

Argus is a desktop security scanner (Tauri + React shell over a Python
engine). It reads a codebase or attacks a running target, then reports what it
found. Named for Argus Panoptes, the hundred-eyed guardian of Greek myth.

## Who uses it

A developer or security engineer auditing their own code or deployment,
working alone, on a desktop. **[assumed]** Some want a bright window and some a
dark one, so there are two themes and the first run follows the system.

## What must stay true

- **Never fabricate findings.** The app ships with no demo data. Every
  finding, count, model and path shown comes from the real engine. If there is
  no data, the screen says so plainly rather than showing a placeholder chart.
- **Report honestly.** A blocked or inconclusive scan says so; it never reads
  as "clean".
- **Never claim more depth than was proven.** A hole goes only as deep as the
  evidence does. If Argus can't tell which line let an attack in, it says so.
- **Nothing scrolls.** Every app screen fits the window, down to 1180 by 760.
- Six screens: Overview, New scan, Live attack, Findings, Code, Settings.
- Real data lives in `gui/src/store.ts` (zustand) via Tauri IPC; the browser
  dev build reads an optional `report.json` and is otherwise empty.

## Mode

**Operate.** The user is completing a task, not being persuaded. Scanability
and honest state outrank expression. The core is the expressive part, and it is
also the readout: every mark on it is a real finding or a real agent.

The website is **Persuade**: it uses the same core to show one idea, how far an
attack gets.

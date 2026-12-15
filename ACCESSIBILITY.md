# Accessibility Statement for TIME-SWAP & `.CTgraph`

## Commitment

TIME-SWAP is committed to making encrypted storage, container verification, and data recovery workflows accessible to people with diverse abilities across command-line, web, and desktop interfaces. We aim to align web and desktop user interfaces with **WCAG 2.1 Level AA** guidelines and ensure CLI tools remain compatible with screen readers and automated assistive workflows.

## Supported Environments & Accessibility Features

- **Command-Line Interfaces (`ctgraph`, `ctgraph-py`)**:
  - Plain-text, structured JSON output (`inspect`, `verify`, `verify-authenticity`, `recover`) compatible with terminal screen readers, braille displays, and scripting tools.
  - Non-interactive flags (`--passphrase`, `--trusted-pub`, `--out-dir`) avoid forcing timed or visual prompts.
- **Web Dashboard (`apps/web`)**:
  - Semantic HTML5 landmarks (`<header>`, `<main>`, `<section>`), explicit form inputs and `<button type="button">` controls, high-contrast dark theme palette, and zero external font/icon dependencies.
  - Supports browser zoom and keyboard focus navigation without requiring pointer-only interactions.
- **Desktop Application (`apps/desktop`) & SDKs**:
  - Shared `ctgraph-core` engine allows assistive or custom UI wrappers to invoke all container operations via CLI, Python SDK, Node.js SDK, or C FFI.

## Known Limitations

- **Assistive Technology Testing Scope**: The Web Dashboard (`apps/web`), Tauri Desktop UI (`apps/desktop`), and mobile bridges (`apps/mobile`) have not yet undergone formal testing with NVDA, JAWS, VoiceOver, or Orca screen readers.
- **ARIA Live Regions & Focus Management**: Dynamic status updates in `apps/web/static/app.js` currently update text containers directly and do not yet announce status changes via `aria-live` regions.
- **Color Contrast & Theme Options**: Only a single dark theme (`apps/web/static/styles.css`) is currently provided; a light/high-contrast toggle is not yet implemented.
- **Binary Container Inspection**: `.CTgraph` files are binary ZIP containers whose encrypted metadata is inaccessible without `inspect` / `verify-authenticity` / `recover` tooling.

## Reporting Accessibility Barriers

If you encounter an accessibility barrier in any TIME-SWAP component, please report it so we can address it:

1. Open an issue at [ALLAY-XD-20/CTgraph Issues](https://github.com/ALLAY-XD-20/CTgraph/issues/new/choose) using the Bug Report template.
2. Include:
   - The component or file affected (`ctgraph-py`, Web Dashboard, Desktop app, docs).
   - Your operating system, browser, terminal, or assistive technology (e.g., NVDA, VoiceOver, Orca, keyboard-only navigation).
   - Steps to reproduce the barrier and the expected accessible behavior.
3. For issues that also involve security or private-key handling, please report via **GitHub Security Advisories** as described in [SECURITY.md](SECURITY.md).

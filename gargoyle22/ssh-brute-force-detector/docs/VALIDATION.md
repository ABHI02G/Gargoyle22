# Gargoyle22 validation

Local checks: Linux, Python 3.12.16, 2026-12-06. Internal package build: 0.5.0.

- 148 tests pass, including existing detector/firewall/recovery tests.
- Added form tests: cursor editing, control-character rejection, cancellation,
  validation errors retaining values, long forms, and resize preservation.
- Tests verify that UI layouts do not render version labels and that the terminal
  module no longer calls Python input() for shell prompts.
- Installed-wheel pseudo-terminal test verified one uninterrupted curses screen:
  profile creation, checks, invalid-profile correction/cancellation, demo creation,
  live monitoring (17 events / two detections), filtering, confirmed unblock,
  JSON export, Help, graceful monitor shutdown and enforcement cancellation.
- The same test verified exactly one alternate-screen entry/exit and no visible
  build number throughout the workflow.
- Detection engine, firewall helper and database schema are unchanged.

Real nftables, sudo and systemd integration require the user's Linux VM. Earlier
user screenshots established working blocking and recovery on an earlier release;
repeat that test after installing this build. Native Windows curses and remote CI
were not tested. No claim of production certification is made.

The included preview images use the actual layout renderer with synthetic data.

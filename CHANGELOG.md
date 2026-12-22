# Changelog

## 0.2.0 (2026-12-22)

- Update with one click in `hostdog ui`, or with `hostdog upgrade`. Only versions built by the public repository are accepted, and the previous version comes back if the new one does not start.
- The daily digest and the page say when there is a newer version (`updateCheck`).
- An old copy of the command can no longer replace a newer installed service.

To update from 0.1, run once: `npm install -g hostdog@latest && hostdog upgrade`.

## 0.1.1 (2026-12-22)

First version published by GitHub Actions, with npm provenance. The program is the same as 0.1.0.

## 0.1.0 (2026-12-22)

First version: SSH, process, file and network detection, chat alerts, optional triage and a daily inspection of the whole machine with Claude Code or Pi, a systemd service, a local settings page (`hostdog ui`), and sign-in with a Claude subscription (`hostdog login`).

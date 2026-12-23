# Changelog

## 0.5.0 (2026-12-23)

- The daily inspection uses the model chosen for the Agent, and no longer has its own. `inspection.model` in an existing configuration is ignored. If you relied on the old default (Sonnet) while alerts use Haiku, choose Sonnet for the Agent: smaller models call ordinary changes suspicious more often.

## 0.4.0 (2026-12-23)

- Choose how hard the Agent thinks, on the Agent page or with `agent.effort`. Left empty, nothing changes.
- Fixed: the page showed the word "false" at the top right when it was opened with a one-time link.

## 0.3.0 (2026-12-22)

- `hostdog ui enable` keeps the page open at a fixed address, with a password instead of a one-time link. `hostdog ui password` makes a link for a new password, `hostdog ui disable` closes the page. It is off unless you enable it.
- Repeated wrong passwords on that page are slowed down and raise an alert.
- An open page reconnects by itself after a restart or a network problem, and keeps unsaved changes.
- Fixed: `hostdog scan` and `hostdog run` failed for normal users on a machine where the service is installed.

## 0.2.0 (2026-12-22)

- Update with one click in `hostdog ui`, or with `hostdog upgrade`. Only versions built by the public repository are accepted, and the previous version comes back if the new one does not start.
- The daily digest and the page say when there is a newer version (`updateCheck`).
- An old copy of the command can no longer replace a newer installed service.

To update from 0.1, run once: `npm install -g hostdog@latest && hostdog upgrade`.

## 0.1.1 (2026-12-22)

First version published by GitHub Actions, with npm provenance. The program is the same as 0.1.0.

## 0.1.0 (2026-12-22)

First version: SSH, process, file and network detection, chat alerts, optional triage and a daily inspection of the whole machine with Claude Code or Pi, a systemd service, a local settings page (`hostdog ui`), and sign-in with a Claude subscription (`hostdog login`).

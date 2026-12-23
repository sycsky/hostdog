# hostdog

[简体中文](README.zh-CN.md)

A host intrusion watchdog for Linux servers. It detects break-ins with rules, alerts you in chat, and can have an AI Agent (Claude Code or Pi) explain each alert.

```bash
npx hostdog scan      # check this machine once; needs no root and changes nothing
```

## What it detects

| Area | Examples |
|---|---|
| Logins | SSH password guessing, a login that succeeds after many failures, root password logins, logins from new addresses, forged log entries |
| Processes | reverse shells, crypto miners, programs in `/tmp` or `/dev/shm`, fileless programs, web servers starting shells, log deletion |
| Files | changes to `authorized_keys`, sudoers, `sshd_config`, PAM, cron, systemd units, `ld.so.preload`, user accounts |
| Network | new listening ports, connections to ports used by miners and remote-control tools |

Alerts go to Feishu, DingTalk, WeCom, Telegram, Slack or any JSON webhook.

## Install

You need a Linux server with systemd and Node.js 22.13 or later. Ubuntu and Debian are the supported targets.

```bash
npm install -g hostdog
hostdog setup         # choose an Agent and alert channels; asks for sudo to install the service
hostdog test          # send a test alert
hostdog doctor        # check configuration and permissions
```

`setup --dry-run` shows what would be installed. To install without questions, write a config file and run `hostdog setup --config hostdog.json --yes`.

| Command | |
|---|---|
| `hostdog status` | is detection running, and what does it cover |
| `hostdog alerts -n 50` | recent alerts, including those not sent |
| `hostdog ui` | settings and alerts in your browser |
| `hostdog ui enable` | keep that page open all the time, with a password |
| `hostdog inspect` | have the Agent inspect the whole machine now |
| `hostdog login` | sign in to Claude Code with your own Claude subscription (`--console`: API billing) |
| `hostdog upgrade` | update to the newest version, including the installed service |
| `hostdog uninstall [--purge]` | remove |

## Limits you should know about

- **Root can switch it off.** An attacker with root can stop hostdog or delete its records. It does not yet send its log to another machine or raise an alarm when it goes silent. If the daily digest stops arriving, find out why.
- **Short-lived processes can be missed.** Processes are polled every 2 seconds.
- **It starts from today.** The first run records the current files and ports as normal. It flags known-bad content already there, but it cannot tell that an existing SSH key is not yours.
- **It only alerts.** It never blocks addresses or kills processes.

It complements firewalls, updates and backups; it does not replace them.

## Updates

hostdog asks npm once a day whether there is a newer version, and says so in the daily digest and in `hostdog ui`. It never updates by itself: click "Update" in the page, or run `hostdog upgrade`.

Before it replaces anything, it checks that npm lists the package as built by this public repository's release workflow, checks the checksum, and tries the new version out. A version uploaded with a stolen npm login is refused. If the service does not start with the new version, the previous one comes back. The page stays open during the update; detection pauses for a few seconds.

| Installed as | Update from the page |
|---|---|
| Service (`hostdog setup`) | yes |
| `npm install -g`, in a directory you can write to | yes; a running `hostdog run` restarts by itself |
| `npm install -g` with sudo, npx, pnpm, source | no; the page shows the command to run |

The page updates the service in `/opt/hostdog`, not the `hostdog` command from npm. An older command still works, but it cannot take the service back to its own version. Updates need access to `registry.npmjs.org`. `"updateCheck": false` turns the daily check off.

Version 0.1 cannot do this yet. Run once: `npm install -g hostdog@latest && hostdog upgrade`.

## AI triage (optional, off by default)

| Severity | What happens |
|---|---|
| high, critical | You are alerted at once. The Agent's analysis follows as a second message. |
| medium | The Agent looks first. If it is at least 80% sure the event is harmless, the alert is archived and listed in the daily digest. If the Agent fails, you get the alert anyway. |
| low | Stored and counted in the digest. |

The Agent can raise a severity but never lower it.

**What leaves your server:** for each analysed alert, the rule, the event and up to 20 related events (command lines, usernames, IP addresses, changed lines of system files) go to your model provider. Common secret formats are masked first, but masking cannot catch everything. To keep data local, use Pi with a local model.

### Daily inspection

Rules see one event at a time. Once a day, the Agent also looks back at the whole machine and connects what happened: logins and sudo commands, accounts, SSH keys, scheduled jobs and services, processes, connections, changed files and packages, and earlier alerts. Anything suspicious is sent as an alert, together with the recorded evidence.

It starts as soon as an Agent is enabled, at 04:00 server time by default. A missed inspection is made up for. If it fails three times, you are told, because silence would look like a clean result. A finding you were already told about is not sent again for 7 days unless it gets worse.

Change it on the "Daily inspection" page of `hostdog ui`, or in the configuration:

```json
"inspection": { "hour": 4, "maxBudgetUsd": 0.5, "notes": "tunnel.sh is our maintenance channel." }
```

The model and thinking effort are those of the Agent. `"hour": null` turns the schedule off. `notes` tells the Agent what is normal on this machine, which avoids false alarms. With Claude Code, an inspection in our tests cost about $0.02 to $0.20 at API prices.

**What an inspection sends:** an overview of up to about 80,000 characters with command lines, usernames, IP addresses, public key fingerprints, scheduled commands and file names, masked in the same way. It does not read shell histories or your documents.

**A clean result is not proof.** The Agent judges only what hostdog can see, and it can be wrong. The result lists what could not be checked.

### Setting up the Agent

**Claude Code:** `sudo npm install -g @anthropic-ai/claude-code`, then choose how it signs in:

- **Claude account** (a Pro, Max, Team or Enterprise subscription, or a Console account): press "Sign in" on the Agent page of `hostdog ui`, or run `hostdog login`. Open the link, approve, and paste the code back.
- **API key:** enter it in `setup` or on the Agent page.

The official Claude Code does the sign-in and keeps the credentials in `/var/lib/hostdog/agent/`; hostdog does not store them. Sign in with your own account only: usage counts against your plan, and Anthropic does not allow third-party tools to use subscriptions on behalf of other people ([details](https://code.claude.com/docs/en/legal-and-compliance)). Each analysis is capped by `agent.maxBudgetUsd`.

**Pi:** `sudo npm install -g @earendil-works/pi-coding-agent`. Pi needs Node.js 22.19 or later, and hostdog must run on that version too. Set `agent.model` to `provider/id` and put the provider's key in `agent.env`. For a local model, describe the endpoint in `/var/lib/hostdog/agent/.pi/agent/models.json`:

```json
{ "providers": { "local": { "baseUrl": "http://127.0.0.1:8080/v1", "api": "openai-completions", "apiKey": "none", "models": [{ "id": "my-model" }] } } }
```

**Thinking effort:** `agent.effort`, or the Agent page. Higher levels judge more carefully, but are slower and use more. Claude Code takes `low`, `medium`, `high`, `xhigh` or `max`; Pi takes `off`, `minimal`, `low`, `medium`, `high` or `xhigh`. Empty means the default. If analyses then stop at the cost limit, raise `agent.maxBudgetUsd`.

The Agent must be installed where only root can write. hostdog refuses to run a copy that another user could replace.

## Settings in the browser

`hostdog ui` opens a local page with status, alert trends, Agent analyses, daily inspections, alert channels, Agent settings and rule switches. It has dark and light themes and works on a phone. It prints a link that works once.

The page listens on `127.0.0.1` only. For a remote server, first run this on your own computer, then open the link there:

```bash
ssh -L 8377:127.0.0.1:8377 you@your-server
```

In a [code-server](https://github.com/coder/code-server) terminal you need no tunnel:

```bash
hostdog ui --code-server
```

This accepts requests for your code-server address as well, requires https, and still needs the one-time link. Web apps you open through the same code-server share its origin, so do not run untrusted ones there.

It closes after 15 idle minutes. Stored secrets can be replaced there but never read. Saving restarts the service; if it does not start, the previous settings return. Do not put this page behind a public proxy.

### Keep the page open

With the service installed, the page can stay open at a fixed address that you can bookmark:

```bash
hostdog ui enable                  # or: hostdog ui enable --code-server
```

It prints a link for choosing a password, which works once and within 24 hours. From then on you sign in with that password, and each browser stays signed in for 30 days. The page starts with the server and survives updates.

| | |
|---|---|
| Change the password or sign out | the key icon at the top right of the page |
| Forgot the password | `hostdog ui password` prints a new link |
| Close the page again | `hostdog ui disable` |

It still listens on `127.0.0.1` only, so you reach it through an SSH tunnel or code-server as above. After five wrong passwords in a row, each further try has to wait, from 30 seconds up to 15 minutes, and hostdog raises an alert.

## Configuration

`/etc/hostdog/config.json`; restart with `sudo systemctl restart hostdog` after a change. `hostdog run` in the foreground applies changes by itself. Every setting is optional, and unknown settings are errors.

```json
{
  "lang": "en",
  "minNotify": "medium",
  "channels": [
    { "type": "telegram", "token": "123:abc", "chatId": "456" },
    { "type": "webhook", "url": "https://example.com/hook", "secret": "signs the body as X-Hostdog-Signature" }
  ],
  "agent": { "backend": "claude", "path": "/usr/bin/claude", "model": "haiku", "effort": "medium", "auth": "apiKey", "env": { "ANTHROPIC_API_KEY": "..." }, "maxPerHour": 20, "maxBudgetUsd": 0.1 },
  "collectors": { "files": { "paths": ["/var/www/html/*.php"] } },
  "rules": { "disable": ["ssh-new-source"] },
  "digestHour": 9,
  "retentionDays": 30,
  "updateCheck": true
}
```

### Your own rules

Put JSON files in `/etc/hostdog/rules.d/`. A rule with the id of a built-in one replaces it. See [`rules/default.json`](rules/default.json) for all built-in rules.

```json
[
  {
    "id": "backup-dir-exec",
    "title": "Program started from the backup directory",
    "severity": "high",
    "event": "process.start",
    "when": { "all": [
      { "field": "exe", "op": "prefix", "value": "/srv/backup/" },
      { "not": { "field": "uid", "op": "eq", "value": 0 } }
    ] },
    "dedupeBy": ["exe"]
  }
]
```

Operators: `eq`, `in`, `prefix`, `regex`, `exists`, `gte`, `lte`, combined with `all`, `any` and `not`. `threshold` and `after` count events over time. Regexes run on text that attackers choose, so avoid patterns such as `a.*b.*c`; use bounded gaps like `.{0,100}`.

## How it protects itself

- The service runs as its own user with two read-only privileges (`CAP_DAC_READ_SEARCH`, `CAP_SYS_PTRACE`) in a systemd sandbox. The system calls that could modify other processes are blocked.
- Its code is copied to `/opt/hostdog`, where only root can write. npm directories are often writable by a normal user, who could otherwise take over the service.
- The Agent gets no tools and none of those privileges. Evidence is passed as untrusted data, and its answer must match a fixed format.
- The settings page is off until you run `hostdog ui`, and only stays open after `hostdog ui enable`. Its web server runs as the `hostdog` user; only a small process that saves settings and installs updates keeps root.
- No runtime dependencies and no install scripts.

See [SECURITY.md](SECURITY.md) for the threat model.

## Development

```bash
npm ci
npm test              # Node.js 22.18 or later
npm run typecheck
npm run build && node dist/cli.js run     # run in the foreground, printing alerts
CI=true node test/service/check.mjs       # installs a real service: throwaway machines only
```

New alert channels go in `src/notify/channels.ts`, Agents in `src/agents/backends.ts`, and collectors implement `Collector` from `src/types.ts`. The settings page is plain JavaScript in `web/`, with its server in `src/ui/`.

## License

Apache-2.0

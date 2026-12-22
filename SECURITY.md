# Security

## Reporting a vulnerability

Use "Report a vulnerability" on the Security tab of the GitHub repository. Please do not open a public issue.

## Threat model

hostdog assumes that attackers control remote input (usernames, URLs, HTTP headers), may run code as an unprivileged local user, and read this source code.

| Attack | Defence |
|---|---|
| Prompt injection through logs, command lines or files | The Agent has no tools and no privileges. It cannot hold back high or critical alerts or lower a severity. Medium alerts it archives are listed in the daily digest. |
| Prompt injection aimed at the daily inspection | hostdog gathers the evidence itself, read-only, and hands it over as untrusted data. Each finding must point to recorded evidence, which the alert shows unchanged. An inspection can only add alerts: it cannot close, lower or delete one. |
| Burying traces among many harmless entries | Unusual and new entries come first when the overview has to be shortened, and the Agent is told how many were left out. |
| Forged log lines | SSH results count only when journald confirms that root wrote them. Usernames cannot change the parsed address. |
| Replacing hostdog or the Agent on disk | The service runs a root-owned copy, and refuses an Agent that other users could replace. |
| Tricking the file watcher with links or pipes | Links are not followed, reads are bounded, and `authorized_keys` content is reduced to fingerprints. `/etc/shadow` is only hashed. |
| Alert floods that hide a real attack | Critical alerts have their own allowance and are sent first. Whatever is held back is counted and reported. |
| Slowing detection with hostile input | Values are cut to a maximum length, and built-in patterns are tested against worst-case input. |
| Reaching the settings page (`hostdog ui`) from a web site or another local user | It listens on 127.0.0.1 while the command runs, needs a one-time token, and rejects foreign Host and Origin headers. It uses no cookies, which other local ports could read. With `--code-server`, exactly one https address is accepted in addition. |
| Getting into the page that stays open (`hostdog ui enable`) | It is off by default, listens on 127.0.0.1 only, and asks for a password. Only a salted scrypt hash is stored. After five wrong passwords in a row every further try has to wait, up to 15 minutes, and an alert is raised. Sessions end after 30 days, on signing out, and when the password changes; the server keeps only their checksums. The first password is set with a one-time link that root has to create. |
| Stealing the Claude sign-in | Claude Code signs in by itself and keeps the credentials in a directory only the `hostdog` user can read. The page passes on the sign-in link, after checking that it leads to Anthropic, and the one-time code. Neither is stored or logged. |
| Taking over the settings page | It cannot show stored secrets, choose an arbitrary program for the Agent, or set environment variables other than API keys. |
| A malicious version on npm, for example after an npm login was stolen | Nothing is installed without a click or a command. hostdog only accepts a version whose npm provenance names this repository, its release workflow and the matching tag, and whose checksum is the one in that statement. It relies on npm having verified the statement's signature. The page can only ask for an update: the version is chosen and checked by the small root process. |
| A package that writes outside its directory | hostdog unpacks it itself and accepts plain files with ordinary names only. npm and install scripts are never run as root. |
| Script injection through alert content | The page inserts text only, and its content security policy blocks inline code. |
| Links, mentions or fake lines in chat messages | Messages are plain text with links defanged and control characters removed. |

## Not covered yet

- An attacker with root can stop hostdog, change its records or hide from it with a kernel rootkit. Sending records to another host and alerting on silence are planned.
- An attacker who gains the `hostdog` user can read the webhook addresses and API key in its configuration, and the credentials of a signed-in Claude account.
- A browser that is signed in to the page that stays open keeps its session in local storage. Web apps with the same origin, such as others opened through the same code-server path, could read it. They could use code-server's terminal as well.
- Another local user can keep the sign-in form of that page waiting by entering wrong passwords. Browsers that are signed in are not affected, and a link from `hostdog ui password` always works.
- An attacker who controls the GitHub repository, or npm itself, can publish a version that passes the update checks.
- Processes that start and end between two polls, and detailed network activity inside containers.
- A prompt injection or a wrong judgement may make a daily inspection miss something. A clean result is not proof that the machine is clean, and does not change what the rules detect.
- A prompt injection may still get a **medium** alert archived. Turn the Agent off if you cannot accept that.

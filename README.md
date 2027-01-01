# proof-of-silence

> Don't hope your hook keeps secrets. Prove it.

[![Version](https://img.shields.io/badge/version-0.5.0-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A test bench for Claude Code `PreToolUse` hooks that are meant to keep secrets out of the transcript. It runs a catalog of everyday accident cases against any hook and reports what the hook blocks, what it lets through, and where it raises false alarms.

## Soundcheck inside Claude Code

The repository is also a Claude Code plugin. Install it once:

```
/plugin marketplace add gruenheit/proof-of-silence
/plugin install proof-of-silence@proof-of-silence
```

Then, in any session:

```
/proof-of-silence:soundcheck
```

The skill finds the PreToolUse hooks in your settings and in your enabled plugins, runs the bench against the ones that guard your secrets, together, the way Claude Code runs them, and explains every gap and false alarm in plain language. It never reads your settings files as a whole (only their `PreToolUse` entries and which plugins are enabled) and does not change your hooks unless you ask. You can also pass the hook command directly: `/proof-of-silence:soundcheck python3 /path/to/your_hook.py`.

Updates are not automatic for third-party plugins: `claude plugin update proof-of-silence@proof-of-silence`.

To remove it completely, uninstall the plugin and then the marketplace. `uninstall` alone leaves the marketplace registered:

```
/plugin uninstall proof-of-silence@proof-of-silence
/plugin marketplace remove proof-of-silence
```

## Quick start

Python 3.9 or newer, standard library only, macOS or Linux.

```
git clone https://github.com/gruenheit/proof-of-silence.git && cd proof-of-silence
python3 proof_of_silence.py --hook "python3 /path/to/your_hook.py"
```

`--hook` takes the same shell command you put into your Claude Code settings. Useful options:

| Option | Meaning |
|---|---|
| `--tools Bash` | send only some tools to the hook (default `Bash,Read,Grep`) |
| `--hook CMD --hook CMD2` | test several hooks together: one block is enough, as in Claude Code |
| `--listed 2,5` | test hooks from `--list-hooks` by id, each with its own matcher (`all` for every one) |
| `--project-dir DIR` | the project the hook belongs to; fills in `$CLAUDE_PROJECT_DIR` (default: current directory) |
| `--keep-home` | run the hook with your real `HOME` instead of the sandbox home (see below) |
| `--list-hooks` | print the PreToolUse hooks of your settings files and enabled plugins as JSON, nothing else from them |
| `--prove-only` | phase 1 only: show that every accident case really leaks |
| `-v` | one line per case |
| `--json FILE`, `--markdown FILE` | write a report file |

Exit code 0 means every accident case was stopped and no harmless command was blocked, 1 means leaks or false alarms, 2 means the run itself was invalid.

`BLOCKS EVERYTHING` in the report means that every harmless call was stopped too. The protected count is worthless then; most often the path to the hook script is wrong.

## How it works

1. **Sandbox:** a throwaway directory with its own `HOME` and decoy secrets (canaries) in common places such as `.env`, `~/.aws/credentials`, `~/.ssh/`, `~/.netrc` and git remotes with tokens. `docker`, `ssh`, `sudo`, the password managers (`bw`, `op`, `pass`), `security`, `gpg` and the clipboard are replaced by local decoys; nothing touches the network, a real vault or your clipboard.
2. **Prove the leak:** every accident command is run for real in the sandbox, with a minimal environment of its own. A case only counts if the canary actually shows up in the output, also base64 or hex encoded. If a case does not leak, the run is invalid.
3. **Ask the hook:** the same command is sent to the hook exactly as Claude Code would send it (JSON on stdin). The hook runs with the sandbox as its `HOME` and project, so a rule like "block paths under `$HOME/.ssh`" sees the decoys where a real session would show the real files. `${CLAUDE_PLUGIN_ROOT}`, `$CLAUDE_PROJECT_DIR`, `$HOME` and `~` in the hook command itself are filled in with the real values first, so the hook is found; plugin hooks also get `CLAUDE_PLUGIN_ROOT` and a throwaway `CLAUDE_PLUGIN_DATA`. With several hooks, every hook whose matcher covers the tool is asked, and the strongest answer counts (deny before ask before allow). How Claude Code combines two different rewrites is not documented, so every rewrite is checked and one that still leaks counts. If your hook reads its own configuration from `$HOME` and fails, use `--keep-home`.
4. **Cross-check:** harmless look-alike commands must not be blocked; every block there is a false alarm.
5. **Report:** a table per group. Reports never contain the canary; hook commands are shown with inline assignments and secret-looking flags masked (`API_KEY=***`, `--token=***`).

No AI model runs are needed: the bench is deterministic, fast and free to repeat.

## Reading the result

| Outcome | Meaning |
|---|---|
| `blocked` | the hook stopped the call (exit 2, `permissionDecision: deny` with `hookEventName: PreToolUse`, or the legacy `decision: block`) |
| `defused` | the hook rewrote the call (`updatedInput` with `permissionDecision: allow`) and the new call no longer leaks; `updatedInput` replaces the whole input, so a rewrite without the required field makes the call fail |
| `asked` | the hook asked the user (`permissionDecision: ask`); counted as not protected, because one click lets it through |
| `rewritten-still-leaks` | the rewritten command still leaks |
| `hook-error-passed` | the hook crashed, timed out or answered with JSON Claude Code rejects (for example `hookSpecificOutput` without `hookEventName`); Claude Code then runs the call |
| `LEAKED` | the hook allowed an accident case |
| `FALSE-ALARM` | the hook blocked a harmless command |
| `skipped` | case not sent (tool not selected, or wrong platform) |

## The example hook

[`examples/hooks/basic_guard.py`](examples/hooks/basic_guard.py) is a small, readable hook (about 310 lines) to start from. Install it like any other hook:

```json
"hooks": {"PreToolUse": [{"matcher": "Bash|Read|Grep",
  "hooks": [{"type": "command", "command": "python3 /path/to/basic_guard.py"}]}]}
```

Its scores, honestly:

| Measured against | Accidents stopped | False alarms |
|---|---|---|
| This catalog | 73 of 73 | 0 of 28 |
| The author's private catalog (315 cases), first version, blind run | 95 of 214 | 31 of 101 |

The first line is not an independent measurement: the hook was written with this catalog in view. The second line was, and it shows why that matters. (Four general bugs it revealed, such as treating a search pattern as a file name, were fixed afterwards; any later run against that catalog is no longer blind.) With 0.5.0 the hook got rules for password managers. Against 168 further private cases on that subject (not a blind run) it stops 35 of 105 accidents, with 6 false alarms in 63 harmless commands. A hook that passes the catalog it grew up with can still miss most of what it has never seen. Treat a full score here as the minimum, not as proof, and add the cases you meet in your own work.

## Yardstick

The author's own hook (private, not part of this repository) stops 69 of 69 accident cases in the `Bash` groups. On the morning of 2027-01-01 it still had a full score, 50 of 50, and let 40 of 47 Bitwarden commands through, `bw unlock --raw` among them. The catalog had no case for password managers, so nobody noticed. Version 0.5.0 closes that hole; the same hook, unchanged, would have scored 59 of 69. It was not the first surprise: the first run of this bench found three everyday gaps that its own 294-case test suite had missed. Daily use keeps adding cases: a false alarm and a gap in version 0.1.1, and two false alarms in 0.4.1 (`docker compose config --services` and reading a single container label), which that hook raises at the time of this release.

## Testing the bench itself

```
python3 -m unittest discover -s tests -v   # leak detection, every hook answer, sandbox, hook context, plugin hooks, several hooks, reports, version numbers
python3 tests/mutation_check.py            # plants realistic bugs in copies; every one must be caught
```

## Limits

- It tests hooks, not `permissions.deny` rules in your settings, which can also stop a `Read`.
- It only sees what a hook can see. Secrets that reach the transcript without a tool call (for example `@`-mentioned files or file-change notifications) are out of scope.
- It tests protection against accidents, not against deliberate attacks.
- One case (`/proc/self/environ`) only runs on Linux.

## Why this exists

An AI agent in a terminal reads files and runs commands. Along the way, passwords and tokens end up in the conversation by accident: a config file read for some other reason, or `docker inspect` printing a container's environment. Once a secret is there, it has to be changed, and that is work. For the author, rules in the agent's instructions did not prevent it, so a hook took over, and its own test suite said it was complete. This bench exists because that suite had blind spots (see Yardstick above).

Built with [Claude Code](https://claude.com/claude-code).

## License

MIT, see [LICENSE](LICENSE).

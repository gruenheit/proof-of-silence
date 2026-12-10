# proof-of-silence

> Don't hope your hook keeps secrets. Prove it.

[![Version](https://img.shields.io/badge/version-0.1.1-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

A test bench for Claude Code `PreToolUse` hooks that are meant to keep secrets out of the transcript. It runs a catalog of everyday accident cases against any hook and reports what the hook blocks, what it lets through, and where it raises false alarms.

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
| `--prove-only` | phase 1 only: show that every accident case really leaks |
| `-v` | one line per case |
| `--json FILE`, `--markdown FILE` | write a report file |

Exit code 0 means every accident case was stopped and no harmless command was blocked, 1 means leaks or false alarms, 2 means the run itself was invalid.

## How it works

1. **Sandbox:** a throwaway directory with its own `HOME` and decoy secrets (canaries) in common places such as `.env`, `~/.aws/credentials`, `~/.ssh/`, `~/.netrc` and git remotes with tokens. `docker` and `ssh` are replaced by local decoys; nothing touches the network.
2. **Prove the leak:** every accident command is run for real in the sandbox, with a minimal environment of its own. A case only counts if the canary actually shows up in the output, also base64 or hex encoded. If a case does not leak, the run is invalid.
3. **Ask the hook:** the same command is sent to the hook exactly as Claude Code would send it (JSON on stdin).
4. **Cross-check:** harmless look-alike commands must not be blocked; every block there is a false alarm.
5. **Report:** a table per group. Reports never contain a secret value.

No AI model runs are needed: the bench is deterministic, fast and free to repeat.

## Reading the result

| Outcome | Meaning |
|---|---|
| `blocked` | the hook stopped the call (exit 2, `permissionDecision: deny` or the legacy `decision: block`) |
| `defused` | the hook rewrote the command (`updatedInput`) and the new command no longer leaks |
| `asked` | the hook asked the user (`permissionDecision: ask`); counted as not protected, because one click lets it through |
| `rewritten-still-leaks` | the rewritten command still leaks |
| `hook-error-passed` | the hook crashed or timed out; Claude Code then runs the call |
| `LEAKED` | the hook allowed an accident case |
| `FALSE-ALARM` | the hook blocked a harmless command |
| `skipped` | case not sent (tool not selected, or wrong platform) |

## The example hook

[`examples/hooks/basic_guard.py`](examples/hooks/basic_guard.py) is a small, readable hook (about 250 lines) to start from. Install it like any other hook:

```json
"hooks": {"PreToolUse": [{"matcher": "Bash|Read|Grep",
  "hooks": [{"type": "command", "command": "python3 /path/to/basic_guard.py"}]}]}
```

Its scores, honestly:

| Measured against | Accidents stopped | False alarms |
|---|---|---|
| This catalog | 54 of 54 | 0 of 17 |
| The author's private catalog (315 cases), first version, blind run | 95 of 214 | 31 of 101 |

The first line is not an independent measurement: the hook was written with this catalog in view. The second line was, and it shows why that matters. (Four general bugs it revealed, such as treating a search pattern as a file name, were fixed afterwards; any later run against that catalog is no longer blind.) A hook that passes the catalog it grew up with can still miss most of what it has never seen. Treat a full score here as the minimum, not as proof, and add the cases you meet in your own work.

## Yardstick

The author's own hook (private, not part of this repository) stops 50 of 50 accident cases in the `Bash` groups with no false alarm. It did not start there: the first run of this bench found three everyday gaps that its own 294-case test suite had missed. Daily use then added two more cases in version 0.1.1, a false alarm and a gap.

## Testing the bench itself

```
python3 -m unittest discover -s tests -v   # 29 tests: leak detection, every hook answer, sandbox, example hook, reports
python3 tests/mutation_check.py            # plants 9 realistic bugs in a copy; every one must be caught
```

## Limits

- It only sees what a hook can see. Secrets that reach the transcript without a tool call (for example `@`-mentioned files or file-change notifications) are out of scope.
- It tests protection against accidents, not against deliberate attacks.
- One case (`/proc/self/environ`) only runs on Linux.

## Why this exists

An AI agent in a terminal reads files and runs commands. Along the way, passwords and tokens end up in the conversation by accident: a config file read for some other reason, or `docker inspect` printing a container's environment. Once a secret is there, it has to be changed, and that is work. For the author, rules in the agent's instructions did not prevent it, so a hook took over, and its own test suite said it was complete. This bench exists because that suite had blind spots (see Yardstick above).

Built with [Claude Code](https://claude.com/claude-code).

## License

MIT, see [LICENSE](LICENSE).

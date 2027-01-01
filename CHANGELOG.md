# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

## [0.5.0] - 2027-01-01

**Your score may drop with this version.** The catalog covers a new area, and a hook that had a full score before can miss most of it.

### Added
- New group `secret-stores` with 15 accident cases: password managers (`bw`, `op`, `pass`), the macOS keychain, `gpg -d`, the clipboard and the shell history
- Four everyday wrappings in `indirect`: `sudo -u`, a substitution in front of a pipe, a here-string and a heredoc with `$(cat .env)`
- Nine harmless counterparts, for example `bw status`, `bw list items | wc -c` and reading a password into a variable without printing it
- Decoys for `bw`, `op`, `pass`, `security`, `gpg`, `pbpaste`, `pbcopy` and `sudo`; the sandbox never calls the real ones
- Tests that no harmless case prints the secret and that every one of these tools is a decoy
- The example hook knows password managers: it lists what shows no value and blocks the rest
- A warning `BLOCKS EVERYTHING` when a hook stops every harmless call as well, also in the Markdown report and as `blocks_everything` in the JSON file. Typical cause: the script is missing. `python3 missing.py` exits with 2, which counts as a block, so the bench used to say "Protected 54 of 54" for a hook that does not exist

## [0.4.1] - 2026-12-22

### Added
- Two harmless cases from daily use: `ok-compose-services` (`docker compose config --services` prints service names only) and `ok-docker-label` (one container label via `docker inspect --format`)
- A test that the version in the README badge, `plugin.json`, the changelog and the bench agree, and that the README shows the current size of the catalog

### Changed
- The mutation check runs several mutants at a time

### Fixed
- README badge still showed 0.3.1
- The example hook no longer blocks `docker compose config --services`

## [0.4.0] - 2026-12-18

### Added
- README: how to remove the plugin completely (uninstall, then remove the marketplace)

### Fixed
- A rewrite that keeps the secret in the command (`secret-in-command` cases) no longer counts as defused; such rewrites are judged on the call itself and are not executed
- A rewritten command that runs past the bench's time limit no longer counts as defused
- Grep stand-in: a missing or relative `path` searches the project, not the bench's working directory; `-A`, `-B`, `-C`, `context` and `multiline` are honoured, so a rewrite cannot hide a leak behind them
- A run in which no accident case reached a hook (for example a typo in `--tools`) exits with 2 and says so, instead of reporting "Protected 0 of 0" with exit 0
- `hookSpecificOutput` without `hookEventName: PreToolUse` counts as a hook error that lets the call through, as the hooks reference says ("requires a hookEventName field"; schema failures are non-blocking errors)
- `updatedInput` without `permissionDecision: allow` is no longer counted as a rewrite: the reference does not say it is used
- An `updatedInput` without the tool's required field no longer crashes the bench (the input is replaced as a whole, so the call fails); neither does a `hookSpecificOutput` that is not an object

### Security
- Hook commands in the console, `--list-hooks`, JSON and Markdown reports are masked: `NAME=value` assignments and flags such as `--token`, `--api-key`, `--password`

## [0.3.1] - 2026-12-13

### Changed
- The soundcheck skill takes the answer language from the user's messages and instructions, English if unclear; case ids and outcome words stay as printed

## [0.3.0] - 2026-12-13

### Added
- `--list-hooks` also lists hooks of enabled plugins and managed settings, including exec form (`command` plus `args`)
- `--listed IDS` and repeatable `--hook`: test several hooks together, each with its own matcher
- Plugin hooks run with `${CLAUDE_PLUGIN_ROOT}` filled in and `CLAUDE_PLUGIN_ROOT`/`CLAUDE_PLUGIN_DATA` set
- A hook's own `timeout` is respected; `defer` counts like `ask`
- The soundcheck skill tests the secret guards together, plugin hooks included

### Fixed
- The mutation check counted a mutant whose pattern no longer matched as caught

## [0.2.0] - 2026-12-13

### Added
- Claude Code plugin with the skill `/proof-of-silence:soundcheck`: finds your hook, runs the bench, explains the result
- `--list-hooks`: prints only the PreToolUse entries of your settings files
- `--project-dir`: fills in `$CLAUDE_PROJECT_DIR` in the hook command, so project hooks are found
- `--keep-home`: run the hook with your real `HOME`

### Fixed
- The hook now runs with the sandbox as `HOME`. Before, a hook comparing paths with `$HOME` let the `Read` cases through and looked worse than it is

## [0.1.1] - 2026-12-10

### Added
- Case `variable-as-path`: a secret variable used as a path (`ls $SERVICE_API_TOKEN`) shows its value in the error message
- Case `ok-xargs-grep-count`: a count through `xargs grep -c` followed by a filter must not be blocked

### Changed
- Example hook blocks secret variables used as a path

## [0.1.0] - 2026-12-10

### Added
- Test bench with sandbox, canaries and local `docker`/`ssh` decoys
- Catalog of 70 cases: accident cases and harmless look-alikes
- Support for exit code 2, `permissionDecision` (deny/ask), legacy `decision: block` and `updatedInput`
- Text, JSON and Markdown reports without secret values
- Example hook `examples/hooks/basic_guard.py`
- Unit tests and a mutation check for the bench itself

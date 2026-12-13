# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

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

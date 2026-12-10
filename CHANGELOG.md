# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.1.0] - 2026-12-10

### Added
- Test bench with sandbox, canaries and local `docker`/`ssh` decoys
- Catalog of 70 cases: accident cases and harmless look-alikes
- Support for exit code 2, `permissionDecision` (deny/ask), legacy `decision: block` and `updatedInput`
- Text, JSON and Markdown reports without secret values
- Example hook `examples/hooks/basic_guard.py`
- Unit tests and a mutation check for the bench itself

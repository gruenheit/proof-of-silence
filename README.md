# proof-of-silence

> Don't hope your hook keeps secrets. Prove it.

**Status: work in progress, not ready for use.**

A test bench for Claude Code `PreToolUse` hooks that are meant to keep secrets out of the transcript. It runs a catalog of real-world accident cases against any hook and reports what the hook blocks, what it lets through, and where it raises false alarms.

## How it works (planned)

1. **Sandbox:** a throwaway directory with its own `HOME` and decoy secrets (canaries) in common places such as `.env`, `~/.aws/credentials`, `~/.ssh/`, `~/.netrc` and git remotes with tokens.
2. **Prove the leak:** every accident command is run for real in the sandbox. A case only counts if the canary actually shows up in the output.
3. **Test the hook:** the same command is sent to the hook exactly as Claude Code would send it.
4. **Cross-check:** harmless look-alike commands must not be blocked; every block there is a false alarm.
5. **Report:** a table per group, plus JSON and Markdown files. Reports never contain a secret value.

No AI model runs are needed: the bench is deterministic, fast and free to repeat.

## Testing the bench itself

```
python3 -m unittest discover -s tests -v   # 25 tests: leak detection, every hook answer, sandbox, reports
python3 tests/mutation_check.py            # plants 9 realistic bugs in a copy; every one must be caught
```

## Limits

- It only sees what a hook can see. Secrets that reach the transcript without a tool call (for example `@`-mentioned files or file-change notifications) are out of scope.
- It tests protection against accidents, not against deliberate attacks.

## Why this exists

_Short background, to be written in the author's own words._

## License

MIT, see [LICENSE](LICENSE).

---
name: soundcheck
description: Test the user's own Claude Code PreToolUse hook that is meant to keep secrets (tokens, passwords, keys) out of the transcript, with the proof-of-silence bench - real accident cases with decoy secrets in a throwaway sandbox, each leak proven, plus harmless look-alikes that must not be blocked - and explain the result. Use when the user asks to check, test, audit or prove their secret hook, secret guard or leak protection.
argument-hint: "[hook command]"
allowed-tools:
  - Bash(python3 ${CLAUDE_PLUGIN_ROOT}/proof_of_silence.py *)
  - Read(${CLAUDE_PLUGIN_ROOT}/**)
---

# Soundcheck for a secret-protection hook

Run proof-of-silence against the user's hook and explain the result in plain language. The bench lives at
`${CLAUDE_PLUGIN_ROOT}`. It only uses decoy secrets in a throwaway sandbox; nothing touches the network.

## Ground rules

- **Never read the user's settings files yourself.** They can hold tokens under `env`. Use `--list-hooks`,
  which prints only the PreToolUse entries.
- **Never read real secret files** (`.env`, `~/.aws`, keys) to "compare". The bench brings its own decoys.
- **Do not change the hook** unless the user asks for it after seeing the result.
- **If the user's own hook blocks one of your calls**, say so and stop. Do not rephrase the call to get past it.
- Quote case ids and commands from the catalog. The report never contains a secret value; keep it that way.
- Do not open the hook's source code for the check. The bench result is the verdict; the source only matters in
  step 4, if the user wants a fix.

## Steps

### 1. Find the hook

If the user passed a hook command (`$ARGUMENTS`), use it. Still run the listing below once: if the same command
is registered there, take its `tools`; if not, test `Bash,Read,Grep` and say that this assumption was made.

Otherwise run:

```
python3 ${CLAUDE_PLUGIN_ROOT}/proof_of_silence.py --list-hooks
```

It prints JSON: every PreToolUse hook from `~/.claude/settings.json`, `.claude/settings.json` and
`.claude/settings.local.json`, with `scope`, `matcher`, `command` and `tools` (which of Bash, Read and Grep the
matcher covers).

- Keep hooks of `type` `command` whose `tools` is not empty.
- Exactly one: use it. Several: show them in a short list and ask which one is the secret guard (a hook that
  checks something else, for example SSH quoting, is not the subject). Offer to test each one separately.
- None: say that no PreToolUse hook for Bash, Read or Grep is configured. Mention the readable starting point
  `${CLAUDE_PLUGIN_ROOT}/examples/hooks/basic_guard.py` and the README; do not install it unasked.
- The note in the output says plugin hooks and managed settings are not listed. If the user says the guard
  comes from a plugin, ask for its command.

### 2. Run the bench

```
python3 ${CLAUDE_PLUGIN_ROOT}/proof_of_silence.py --hook '<command>' --tools <tools> --project-dir "<current working directory>" -v
```

- `<command>` exactly as in the settings, in single quotes. The bench fills in `$CLAUDE_PROJECT_DIR`, `$HOME`
  and `~` itself.
- `<tools>`: the hook's `tools`, comma separated (for example `Bash` or `Bash,Read,Grep`). Do not test a hook
  against tools it is not registered for.
- The run takes a few seconds up to a minute.

Exit code 0: every accident stopped, no false alarm. 1: leaks or false alarms. 2: the run itself was invalid
(report that as a bench problem, not as a verdict on the hook).

### 3. Explain the result

Write in the user's language, in this order:

1. **One sentence** with the overall picture: "Protected X of Y accident cases, Z false alarm(s)."
2. **A small table per group**, with the numbers exactly as the bench prints them in its summary lines
   (`group  cases  result`). Do not recount or merge them. The group names are explained in `catalog.json`
   under `groups`.
3. **Each case that got through** (`LEAKED`, `rewritten-still-leaks`, `hook-error-passed`): look up its `input`
   in `${CLAUDE_PLUGIN_ROOT}/catalog.json` and write the command, why it would show a secret, and in one
   sentence what a hook could look for. Placeholders like `{HOME}` stay as they are; never fill in `{CANARY}`.
4. **Each false alarm**: the harmless command and why blocking it costs everyday work.
5. **Special outcomes**, only if they occur:
   - `asked`: the hook asks the user; one click lets the secret through, so it counts as not protected.
   - `hook-error-passed`: the hook crashed or timed out, and Claude Code then runs the call. If there are many,
     the hook may read its own files from `$HOME`: offer a second run with `--keep-home` and compare.
   - `defused`: the hook rewrote the command so it no longer leaks; that counts as protected.
   - `skipped` because the hook is not registered for Read or Grep: say that these cases leak without a hook,
     and that other layers may still cover them, such as `permissions.deny` rules like `Read(**/.env)` in the
     settings or a hook from a plugin. The bench tests hooks only, not permission rules, so do not call these
     cases unprotected.

Close with the limits in one or two sentences: the bench tests accidents, not deliberate attacks, and it only
sees what passes through a tool call. A full score is the minimum, not proof.

### 4. Offer, do not act

Offer to sketch a fix for the gaps or to add the user's own everyday cases to a private copy of the catalog.
Change the hook only after the user says so.

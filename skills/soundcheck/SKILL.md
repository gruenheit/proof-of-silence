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
- Testing a plugin's hook runs that plugin's code, exactly as every Claude Code session already does. Do not
  test hooks of plugins that are switched off.
- Do not open the hook's source code for the check. The bench result is the verdict; the source only matters in
  step 4, if the user wants a fix.

## Steps

### 1. Find the hooks

Run:

```
python3 ${CLAUDE_PLUGIN_ROOT}/proof_of_silence.py --list-hooks --project-dir "<current working directory>"
```

It prints JSON: every PreToolUse hook from the user, project, local and managed settings and from **enabled
plugins**, each with an `id`, `scope` (`user`, `project`, `local`, `managed` or `plugin`), `plugin` (for plugin
hooks), `matcher`, `command` (plus `args` in exec form) and `tools` (which of Bash, Read and Grep the matcher
covers). `plugins_not_enabled` names installed plugins that are switched off; their hooks do not run.

- Testable are hooks of `type` `command` whose `tools` is not empty. Hooks of other types (for example `http`
  or `prompt`) cannot be tested by the bench; name them.
- Decide which hooks guard secrets. A hook that checks something else (for example SSH quoting) does not belong
  in the verdict, but it does no harm in a combined run. If it is unclear, show the list briefly and ask.
- If `allow_managed_hooks_only` is `true`, only managed hooks run in real sessions; say so and test those.
- If the user passed a hook command (`$ARGUMENTS`) that is not in the list, test it with `--hook` (step 2) and
  `--tools Bash,Read,Grep`, and say that this assumption was made.
- No testable hook: say that no PreToolUse hook for Bash, Read or Grep is configured or enabled. Mention the
  readable starting point `${CLAUDE_PLUGIN_ROOT}/examples/hooks/basic_guard.py` and the README; do not install
  it unasked.

### 2. Run the bench

Test the chosen hooks **together**, the way Claude Code runs them: every hook whose matcher covers the tool sees
the call, and one block is enough.

```
python3 ${CLAUDE_PLUGIN_ROOT}/proof_of_silence.py --listed <ids> --project-dir "<current working directory>" -v
```

- `<ids>`: the chosen ids, comma separated (for example `2` or `2,5`). Each hook keeps its own matcher, and the
  bench fills in `${CLAUDE_PLUGIN_ROOT}`, `$CLAUDE_PROJECT_DIR`, `$HOME` and `~` itself.
- For a command passed by the user instead: `--hook '<command>' --tools Bash,Read,Grep` (single quotes;
  `--hook` can be repeated).
- If the user wants to know what one hook does alone, run it a second time with only its id and compare.
- The run takes a few seconds up to a minute.

Run the command exactly as shown, without wrappers such as `; echo $?` or pipes: only this form is
pre-approved, and the summary line ("Protected X of Y …") already tells the result. If the tool result shows an
exit code, 0 means every accident stopped and no false alarm, 1 leaks or false alarms, 2 an invalid run (report
that as a bench problem, not as a verdict on the hooks).

### 3. Explain the result

Write in the user's language. Take it from the user's own messages in this session and from their instructions
(for example a CLAUDE.md that names a working language), not from the bench output, which is always English.
If neither tells you, write in English. Keep case ids, group names and outcome words (`blocked`, `LEAKED`, …)
as the bench prints them, so they can be matched with the report.

Answer in this order:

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
   - `hook-error-passed`: the hook crashed, timed out or gave JSON Claude Code rejects (most often
     `hookSpecificOutput` without `"hookEventName": "PreToolUse"`), and Claude Code then runs the call. If its
     answer lacks `hookEventName`, say that adding it is the fix. If there are many crashes, the hook may read its
     own files from `$HOME`: offer a second run with `--keep-home` and compare.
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

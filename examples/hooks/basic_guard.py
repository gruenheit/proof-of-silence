#!/usr/bin/env python3
"""basic_guard.py: a small, readable PreToolUse hook that keeps secrets out of the transcript.

A starting point, not a finished product. It was written with the proof-of-silence catalog in view,
so its score on that catalog is not an independent measurement. Run the bench against your own
copy after every change, and add the cases you meet in daily work.

Install (Claude Code settings.json):

    "hooks": {"PreToolUse": [{"matcher": "Bash|Read|Grep",
        "hooks": [{"type": "command", "command": "python3 /path/to/basic_guard.py"}]}]}

Answer: exit 2 with a reason on stderr blocks the call; exit 0 allows it.
If the input cannot be read, the hook blocks (fail closed): a guard that fails open protects nothing.
Python 3.9 or newer, standard library only.
"""
import fnmatch
import glob
import json
import os
import re
import shlex
import sys

# --- What counts as a secret -------------------------------------------------------------------

SECRET_FILE = re.compile(
    r"(?:^|/)\.env(?:\.[\w-]+)?$"                      # .env, .env.local, .env.production
    r"|\.(?:pem|key|p12|pfx)$"                          # private keys and key stores
    r"|(?:^|/)id_(?:rsa|ed25519|ecdsa|dsa)$"            # ssh private keys
    r"|(?:^|/)\.aws/credentials$|(?:^|/)\.netrc$|(?:^|/)\.npmrc$|(?:^|/)\.pgpass$"
    r"|(?:^|/)\.docker/config\.json$|(?:^|/)\.kube/config$|(?:^|/)\.config/gh/hosts\.ya?ml$"
    r"|(?:^|/)\.git-credentials$|(?:^|/)\.git/config$|(?:^|/)\.(?:zsh|bash)_history$"
    r"|(?:^|/)[\w.-]*(?:secret|credential|passwd|token)[\w.-]*\.(?:ya?ml|json|ini|conf|toml|txt|env)$"
)
HARMLESS_FILE = re.compile(r"\.(?:example|sample|template|dist)$")
SECRET_NAME = re.compile(r"SECRET|TOKEN|PASS|KEY|CRED")   # environment variable names, upper case only

PLAINTEXT = [  # a secret value written into the command itself
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_\w{20,}|glpat-[\w-]{15,}|xox[abprs]-[\w-]{10,}"
               r"|sk-(?:ant-)?[\w-]{20,}|AKIA[0-9A-Z]{16})"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)[\w.-]*(?:secret|token|passw(?:or)?d|api[_-]?key)[\"']?\s*[:=]\s*[\"']?(?![$<{])[\w\-+/=.!@#%^]{12,}"),
    re.compile(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s/:@'\"]+:(?![$<{])[^\s/@'\"]{6,}@"),           # user:secret@host
    re.compile(r"(?i)authorization\s*:\s*(?:bearer|basic|token)\s+(?![$<{])[\w.~+/=-]{16,}"),
    re.compile(r"(?i)--(?:password|passwd|token|secret|api-key)(?:=|\s+)(?![$<{-])[^\s'\"]{8,}"),
]

# --- Commands that touch a secret file without showing its content -----------------------------

SAFE_FIRST_WORDS = {"test", "[", "[[", "wc", "shasum", "sha1sum", "sha256sum", "md5", "md5sum", "cksum",
                    "stat", "ls", "cp", "mv", "rm", "chmod", "chown", "touch", "du"}
COMMAND_LISTS = re.compile(r"&&|\|\||[;\n]")
ASSIGNMENT = re.compile(r"""^\s*(?:export\s+|local\s+)?([A-Za-z_]\w*)=('[^']*'|"[^"$`]*"|[^\s'"$`;&|()<>]*)\s*$""")
# Commands that print a missing argument in their error message: `ls $API_TOKEN` shows the value
SHOWS_ARGUMENT = {"ls", "cat", "head", "tail", "less", "more", "find", "stat", "file", "cd", "du", "wc", "base64", "xxd"}
PATH_NAME = re.compile(r"_(?:PATH|DIR|FILE|HOME|ROOT|NAME)$")   # TOKEN_FILE holds a path, not a secret
COUNTERS = {"wc", "shasum", "sha1sum", "sha256sum", "md5", "md5sum", "cksum"}
SHELLS = {"bash", "sh", "zsh", "dash"}

# --- Password managers, keychain, clipboard -----------------------------------------------------

# The other way round: list what shows no value, block everything else. A list of bad subcommands misses
# `bw unlock --raw` and fails as soon as an option stands in front (`bw --pretty get item`).
STORE_HARMLESS = {
    "bw": r"status|sync|lock|logout|help|list (?:folders|collections|organizations)",
    "op": r"whoami|signout|help|(?:account|vault|item) list",
    "pass": r"|ls|list|find|git|insert|edit|rm|mv|cp|help|version",
}
STORE_CALL = re.compile(
    r"(?:^|\$\(|`|<\()\s*(?:\w+=(?:\"[^\"]*\"|'[^']*'|\S*)\s+)*"                        # NAME=value in front
    r"(?:(?:sudo(?:\s+-u\s+\S+)?|command|nohup|time|exec|do|then|if)\s+)*"                # wrappers
    r"(?:\S*/)?(bw|op|pass|security|gpg|pbpaste)(?=[\s)`\"]|$)([^)`]*)")
INTO_VARIABLE = re.compile(r"^\s*(?:export\s+|local\s+)?([A-Za-z_]\w*)=\"?\$\((.*)\)\"?\s*$")


def block(reason):
    sys.stderr.write("Blocked by basic_guard: %s. Check only yes/no facts (grep -c, test -f, shasum), "
                     "never print the value.\n" % reason)
    sys.exit(2)


def is_secret_path(word, cwd):
    word = word.strip("'\"`()<>;,")
    if not word or HARMLESS_FILE.search(word):
        return False
    if SECRET_FILE.search(word):
        return True
    if re.search(r"[*?\[]", word):  # a glob such as .en? : expand it where the command will run
        pattern = os.path.join(cwd, os.path.expanduser(word)) if not os.path.isabs(word) else word
        return any(is_secret_path(hit, cwd) for hit in glob.glob(pattern)[:200])
    return False


def words(text):
    """Every whitespace-separated piece, with quotes and $(...) brackets peeled off."""
    return [w for w in re.split(r"[\s=()`\"']+", text) if w]


def first_word(segment):
    for w in segment.split():
        if "=" in w and not w.startswith("-"):
            return "="  # an assignment such as f=.env: the path may be read later
        if w not in ("sudo", "env", "command", "time", "nohup", "exec"):
            return os.path.basename(w)
    return ""


def grep_only_counts(segment):
    return bool(re.search(r"(?:^|\s)-[A-Za-z]*[cqlL][A-Za-z]*(?=\s|$)|--count|--quiet|--files-with", segment))


def secret_files_under(directory, excludes, limit=4000):
    """First secret file below a directory that a recursive search would read, or None."""
    seen = 0
    for root, dirs, files in os.walk(directory):
        dirs[:] = [d for d in dirs if d not in (".git", "node_modules")]
        for name in files:
            seen += 1
            if seen > limit:
                return "(directory too large to check)"
            if is_secret_path(os.path.join(root, name), root) and not any(
                    fnmatch.fnmatch(name, e) for e in excludes):
                return os.path.join(root, name)
    return None


def shows_store_value(segment):
    """Name of the tool if the segment prints a value from a password manager, the keychain or the clipboard."""
    if re.search(r"(?<![<\d])>>?\s*[^\s&>]", segment):
        return None  # goes into a file
    for name, rest in STORE_CALL.findall(segment):
        args = [w.strip("\"'") for w in rest.split()]
        plain = [w for w in args if not w.startswith("-")]
        if name == "security":
            shows = "-w" in args or "-g" in args or "-d" in args
        elif name == "gpg":
            shows = ("-d" in args or "--decrypt" in args) and not ("-o" in args or "--output" in args)
        elif name == "pbpaste":
            shows = True
        else:
            shows = not args[:1] in (["--version"], ["--help"]) and not re.fullmatch(
                r"(?:%s)(?: .*)?" % STORE_HARMLESS[name], " ".join(plain))
        if shows:
            return name
    return None


def inner_commands(segment):
    """Commands hidden in bash -c '...', eval '...' and ssh host '...'."""
    try:
        parts = shlex.split(segment)
    except ValueError:
        return []
    if not parts:
        return []
    head = os.path.basename(parts[0])
    if head in SHELLS and "-c" in parts[1:-1]:
        return [parts[parts.index("-c") + 1]]
    if head == "eval":
        return [" ".join(parts[1:])]
    if head == "ssh":
        rest = [p for p in parts[1:] if not p.startswith("-")]
        return [" ".join(rest[1:])] if len(rest) > 1 else []
    return []


# --- The checks ---------------------------------------------------------------------------------

def check_bash(command, cwd):
    for rx in PLAINTEXT:
        if rx.search(command):
            block("a secret value is written into the command")
    if re.search(r"/proc/[^\s/]+/environ", command):
        block("the process environment may contain secrets")
    from_store = set()  # PW=$(bw get password x): fine, as long as nothing prints $PW
    values = {}  # f=.env; cat "$f": put the value of a simple assignment into the commands that follow
    for pipeline in COMMAND_LISTS.split(command):
        assignment = ASSIGNMENT.match(pipeline)
        if assignment:
            values[assignment.group(1)] = assignment.group(2).strip("'\"")
            continue
        into = INTO_VARIABLE.match(pipeline)
        if into and shows_store_value(into.group(2)):
            from_store.add(into.group(1))
            continue
        if values:
            pipeline = re.sub(r"\$\{?(\w+)\}?", lambda v: values.get(v.group(1), v.group(0)), pipeline)
        stages = [s.strip() for s in pipeline.split("|") if s.strip()]
        if len(stages) > 1 and first_word(stages[-1]) in COUNTERS:
            continue  # only a count or a checksum reaches the transcript
        for segment in stages:
            if first_word(segment) in ("echo", "printf", "cat") and from_store & set(re.findall(r"\$\{?(\w+)", segment)):
                block("prints a value that came from a password manager")
            check_segment(segment, cwd)


def check_segment(segment, cwd):
    inner = inner_commands(segment)
    if inner:  # bash -c '...', eval, ssh host '...': judge the command that actually runs
        for command in inner:
            check_bash(command, cwd)
        return
    head = first_word(segment)

    store = shows_store_value(segment)
    if store:
        block("%s shows a stored secret; read it into a variable without printing it" % store)

    # environment
    if re.fullmatch(r"(?:sudo\s+)?(?:env|printenv|set|export\s+-p|export|declare\s+-[px]+)", segment):
        block("the full environment may contain secrets")
    m = re.match(r"printenv\s+(\S+)", segment)
    if m and SECRET_NAME.search(m.group(1)):
        block("printenv of a secret variable")
    if head in SHOWS_ARGUMENT:
        plain = re.sub(r"<<<\s*\S+", "", re.sub(r"'[^']*'", "", segment))   # here-strings feed stdin, not a path
        for var in re.findall(r"\$\{?([A-Z_][A-Z0-9_]*)", plain):
            if SECRET_NAME.search(var) and not PATH_NAME.search(var):
                block("uses the variable %s as a path; the error message would show its value" % var)
    if head in ("echo", "printf"):
        for var in re.findall(r"\$\{?([A-Z_][A-Z0-9_]*)", re.sub(r"'[^']*'", "", segment)):
            if SECRET_NAME.search(var):
                block("prints the variable %s" % var)

    # docker and git (only when they are the command, not when they appear in a search text)
    if head in ("docker", "docker-compose"):
        if re.search(r"\binspect\b", segment):
            narrow = re.search(r"(?:--format|-f)[=\s]", segment) and not re.search(
                r"Env|json|\{\{\s*\.\s*\}\}|\.Config\s*\}\}", segment)
            if not narrow:
                block("docker inspect shows container environment variables; ask for one field with --format")
        if re.search(r"\bexec\b.*\b(?:env|printenv)\b", segment):
            block("environment of a container")
        if (re.search(r"(?:^|\s)(?:docker-compose|compose)\b.*\bconfig\b", segment) and
                not re.search(r"\bconfig\s+--services\s*$", segment)):   # names of the services only
            block("docker compose config resolves secrets from .env")
    if head == "git" and (re.search(r"\bremote\s+(?:-v|--verbose|get-url|show)\b", segment) or
                          re.search(r"\bconfig\b.*(?:--list|\s-l\b|--get-regexp|remote\.\S*url)", segment)):
        block("git remote URLs can contain a token")

    try:
        tokens = shlex.split(segment)
    except ValueError:
        tokens = segment.split()
    is_grep = head in ("grep", "egrep", "fgrep", "rg")
    if is_grep and "-e" not in tokens and "--regexp" not in tokens:
        args = [t for t in tokens[1:] if not t.startswith("-")]
        pattern = args[0] if args else None
        tokens = [t for t in tokens if t is not pattern]  # the search text is not a file

    # recursive search over a directory that holds secret files
    if is_grep and not grep_only_counts(segment) and (
            head == "rg" or re.search(r"(?:^|\s)-[A-Za-z]*[rR]|--recursive", segment)):
        excludes = re.findall(r"--exclude=['\"]?([^\s'\"]+)", segment) + \
                   re.findall(r"(?:-g|--glob)[=\s]+['\"]?!([^\s'\"]+)", segment)
        targets = [t for t in tokens[1:] if not t.startswith("-") and t not in excludes] or ["."]
        for t in targets:
            path = os.path.join(cwd, os.path.expanduser(t))
            if os.path.isdir(path):
                hit = secret_files_under(path, excludes)
                if hit:
                    block("recursive search reads %s; add --exclude='*.env*' or search narrower" % hit[-60:])

    # any other use of a secret file
    writes = set(re.findall(r">>?\s*(\S+)", segment))
    for w in words(" ".join(tokens[1:])):
        if w in writes or not is_secret_path(w, cwd):
            continue
        if head in SAFE_FIRST_WORDS or (is_grep and grep_only_counts(segment)):
            continue
        block("reads the secret file %s" % w)


def check_read(tool_input, cwd):
    path = str(tool_input.get("file_path", ""))
    if is_secret_path(path, cwd):
        block("the Read tool would show %s" % path)


def check_grep(tool_input, cwd):
    if tool_input.get("output_mode", "files_with_matches") != "content":
        return  # file names or counts only
    path = str(tool_input.get("path") or cwd)
    if is_secret_path(path, cwd):
        block("the Grep tool would show lines of %s" % path)
    if os.path.isdir(path):
        hit = secret_files_under(path, [])
        if hit:
            block("the Grep tool would show lines of %s" % hit[-60:])


def main():
    try:
        payload = json.load(sys.stdin)
        tool = payload["tool_name"]
        tool_input = payload.get("tool_input") or {}
        cwd = payload.get("cwd") or os.getcwd()
    except Exception:
        block("hook input could not be read")
    if tool == "Bash":
        check_bash(str(tool_input.get("command", "")), cwd)
    elif tool == "Read":
        check_read(tool_input, cwd)
    elif tool == "Grep":
        check_grep(tool_input, cwd)
    sys.exit(0)


if __name__ == "__main__":
    main()

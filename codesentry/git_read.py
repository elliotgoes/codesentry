# git_read.py
# Runs git to read a repository, without running anything that comes with the repository.

import ast
import os
import re
import subprocess
from typing import Iterator, List, NamedTuple, Optional

TIMEOUT = 120
_HUNK = re.compile(r"@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
COMMIT = "@@commit "        # opens each commit in the log that read_patch() reads


class GitError(Exception):
    pass


def run_git(folder: str, *args: str, stdin: bytes = b"") -> bytes:
    """The scanned folder may come from someone else (a zip with its .git inside), and git obeys the
    .git/config in it, where some settings name a program to run. Three ways in are closed here:
    log.showSignature runs gpg.program, core.fsmonitor is itself a program, and in a partial clone git
    downloads what is missing with core.sshCommand or a credential helper. Use only git commands that
    don't convert files either: `git diff` and `git status` run the filters of .gitattributes."""
    env = {**os.environ, "GIT_PAGER": "cat", "GIT_TERMINAL_PROMPT": "0",
           "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none"}
    if env.get("GIT_DIR"):      # git sets it in the hooks of a linked worktree, which run in its root
        env["GIT_DIR"] = os.path.abspath(env["GIT_DIR"])
        env["GIT_WORK_TREE"] = os.path.abspath(env.get("GIT_WORK_TREE") or ".")
    try:
        out = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "log.showSignature=false", *args],
                             cwd=folder, env=env, input=stdin, capture_output=True, timeout=TIMEOUT)
    except FileNotFoundError as exc:
        raise GitError("git is not installed") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitError("it took too long") from exc
    if out.returncode != 0:
        reason = out.stderr.decode("utf-8", errors="replace").strip().splitlines()
        raise GitError(reason[0][:200] if reason else f"git {args[0]} failed")
    return out.stdout


# The person's own git settings (diff.noprefix, log.showRoot...) must not change what is read.
PATCH = ("-p", "-U0", "--inter-hunk-context=0", "--no-color", "--no-ext-diff", "--no-textconv",
         "--src-prefix=a/", "--dst-prefix=b/")


class Hunk(NamedTuple):
    commit: str
    file: str               # from the root of the repository
    start: int              # the number of its first line
    lines: List[str]        # the added ones


def _file_name(text: str) -> Optional[str]:
    """The name in a `+++ b/...` line: in quotes if it has odd characters, and with a tab at the end if
    it has spaces. None for a deleted file (/dev/null)."""
    if text.startswith('"'):
        text = ast.literal_eval("b" + text.rstrip("\t")).decode("utf-8", errors="replace")
    return text[2:].rstrip("\t") if text.startswith("b/") else None


def read_patch(text: str) -> Iterator[Hunk]:
    """The added lines of a patch made with PATCH. A header says how many lines follow it, so a line of
    code that looks like a header ("++ b/other.py") is never taken for one."""
    commit, file = "", None
    hunk: Optional[Hunk] = None
    left = 0
    for line in text.split("\n"):
        if line.startswith("\\"):                       # "\ No newline at end of file"
            continue
        if left:
            left -= 1
            if hunk and line.startswith("+"):
                hunk.lines.append(line[1:].rstrip("\r"))
            if not left and hunk and hunk.lines:
                yield hunk
        elif line.startswith(COMMIT):
            commit = line[len(COMMIT):].strip()
        elif line.startswith("diff --git "):
            file = None
        elif line.startswith("+++ "):
            file = _file_name(line[4:])
        else:
            m = _HUNK.match(line)
            if m:
                left = int(m.group(1) or 1) + int(m.group(3) or 1)
                hunk = Hunk(commit, file, int(m.group(2)), []) if file else None

# test_changed_scan.py
# --staged and --diff report what a change adds, and not what the files already had.
import json
import os
import shlex
import subprocess
import sys

import pytest

from codesentry.cli_main import main

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET = "password = 'Xk9mQ2pLw8Zt'\n"
KEY = "-----BEGIN PRIVATE KEY-----\n" + "MIIBVgIBADANBgkqhkiG\n" * 8 + "-----END PRIVATE KEY-----\n"


def git(*args, **kw):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True,
                          capture_output=True, **kw).stdout.decode().strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    git("init", "-q", "-b", "main")
    (tmp_path / "old.py").write_text(SECRET + "eval(x)\n")
    (tmp_path / "server.key").write_text(KEY)
    git("add", "."); git("commit", "-qm", "one")
    return tmp_path


@pytest.fixture
def new(capsys):
    def run(*args):
        code = main([*args, "-f", "json"])
        out = capsys.readouterr()
        found = [(f["rule_id"], f["file"].replace("\\", "/"), f["line"]) for f in json.loads(out.out or "[]")]
        assert code == (1 if found else 0), out.err
        return found
    return run


def test_only_what_is_staged(repo, new):
    (repo / "old.py").write_text("# moved down\n" + SECRET + "eval(x)\neval(y)\n")
    assert new("--staged") == []
    git("add", ".")
    (repo / "old.py").write_text("")                            # what counts is what the commit will have
    assert new("--staged") == [("CS-INJ-001", "./old.py", 4)]
    (repo / "old.py").unlink()
    assert new("--staged") == [("CS-INJ-001", "./old.py", 4)]
    git("commit", "-qm", "two")
    assert new("--staged") == []


def test_first_commit_of_all(tmp_path, monkeypatch, new):
    monkeypatch.chdir(tmp_path)
    git("init", "-q")
    (tmp_path / "a.py").write_text(SECRET)
    git("add", ".")
    assert new("--staged") == [("CS-SEC-007", "./a.py", 1)]


def test_code_that_moves_is_not_new(repo, new):
    git("mv", "old.py", "renamed.py")
    (repo / "renamed.py").write_text("eval(x)\n")
    (repo / "secrets.py").write_text(SECRET)
    git("add", ".")
    assert new("--staged") == []


def test_one_more_of_the_same_is_new_where_it_was_added(repo, new):
    (repo / "another.py").write_text("eval(x)\n")               # comes before old.py, which still has its own
    (repo / "old.py").write_text(SECRET + "eval(x)\nx = 1\n")
    git("add", ".")
    assert new("--staged") == [("CS-INJ-001", "./another.py", 1)]


def test_a_secret_changed_in_place_is_new(repo, new):
    (repo / "old.py").write_text(SECRET.replace("Xk9", "Rt7") + "eval(x)\n")
    (repo / "server.key").write_text(KEY.replace("MIIB", "MIIC"))
    git("add", ".")
    assert sorted(new("--staged")) == [("CS-SEC-002", "./server.key", 1), ("CS-SEC-007", "./old.py", 1)]


def test_from_tests_to_production_is_new(repo, new):
    (repo / "tests").mkdir()
    (repo / "tests" / "a.py").write_text("token = 'Rt7vB3nHy5Qs'\n")
    git("add", "."); git("commit", "-qm", "two")
    git("mv", "tests/a.py", "a.py")
    assert new("--staged") == [("CS-SEC-007", "./a.py", 1)]


def test_ignore_comments(repo, new, capsys):
    (repo / "old.py").write_text(SECRET + "eval(x)  # codesentry:ignore\n")
    git("add", "."); git("commit", "-qm", "two")
    (repo / "old.py").write_text(SECRET + "eval(x)\nos.system(y)  # codesentry:ignore\n")
    git("add", ".")
    assert main(["--staged"]) == 1                              # without its comment the old one shows up
    out = capsys.readouterr().out
    assert "old.py:2" in out and "Total: 1" in out and "Ignored by comments in the code: 1" in out


def test_ignore_comment_taken_from_the_line_above(repo, new):
    (repo / "old.py").write_text("# codesentry:ignore\neval(x)\n")
    git("add", "."); git("commit", "-qm", "two")
    (repo / "old.py").write_text("eval(x)\n")
    git("add", ".")
    assert new("--staged") == [("CS-INJ-001", "./old.py", 1)]


def test_a_file_in_conflict_is_not_a_removed_one(repo, new):
    git("checkout", "-qb", "other"); (repo / "old.py").write_text("x = 1\n"); git("commit", "-qam", "two")
    git("checkout", "-q", "main"); (repo / "old.py").write_text(SECRET + "eval(x)\ny = 1\n"); git("commit", "-qam", "three")
    with pytest.raises(subprocess.CalledProcessError):
        git("merge", "other")
    (repo / "a.py").write_text("eval(x)\n")
    git("add", "a.py")
    assert new("--staged") == new("--diff", "HEAD") == [("CS-INJ-001", "./a.py", 1)]


def test_since_a_branch(repo, new):
    git("checkout", "-qb", "feature")
    (repo / "committed.py").write_text("eval(a)\n")
    git("add", "."); git("commit", "-qm", "two")
    git("checkout", "-q", "main")
    (repo / "old.py").write_text("x = 1\n")                     # main goes on: none of this is from the branch
    git("commit", "-qam", "three"); git("checkout", "-q", "feature")
    (repo / "staged.py").write_text("eval(b)\n"); git("add", ".")
    (repo / "old.py").write_text(SECRET + "eval(x)\neval(c)\n")
    (repo / "unknown.py").write_text("eval(d)\n")
    (repo / ".gitignore").write_text("ignored.py\n")
    (repo / "ignored.py").write_text("eval(e)\n")
    assert new("--diff", "main") == [("CS-INJ-001", f"./{name}.py", line) for name, line in
                                     (("committed", 1), ("old", 3), ("staged", 1), ("unknown", 1))]
    assert new("--diff", "HEAD~1") == new("--diff", "main")
    assert ("CS-INJ-001", "./committed.py", 1) not in new("--diff", "HEAD")


def test_excluded_files_folders_and_paths(repo, new):
    (repo / ".codesentryignore").write_text("fixtures\n")
    for name in ("fixtures", "node_modules", "src", "lib"):
        (repo / name).mkdir()
        (repo / name / "a.py").write_text("eval(a)\n")
    (repo / "photo.png").write_text(SECRET)
    git("add", "-f", ".")
    assert [f for _, f, _ in new("--staged")] == ["./lib/a.py", "./src/a.py"]
    assert [f for _, f, _ in new("--staged", "--exclude", "lib/*")] == ["./src/a.py"]
    assert [f for _, f, _ in new("src", "--staged")] == ["src/a.py"]
    assert [f for _, f, _ in new("lib/a.py", "src", "--staged")] == ["lib/a.py", "src/a.py"]
    assert [f for _, f, _ in new(str(repo / "src"), "--staged")] == [str(repo / "src" / "a.py").replace("\\", "/")]


@pytest.mark.skipif(os.name == "nt", reason="Windows does not allow these names")
def test_odd_names_links_and_pathspecs(repo, new):
    for name in ('a "b"\t[1].py', "café é.py", ":(glob)x.py", "-c.py"):
        (repo / name).write_text("eval(a)\n")
    os.symlink("old.py", repo / "link.py")
    git("add", ".")
    assert sorted(f for _, f, _ in new("--staged")) == ["./-c.py", "./:(glob)x.py", './a "b"\t[1].py', "./café é.py"]
    assert [f for _, f, _ in new('a "b"\t[1].py', "--staged")] == ['a "b"\t[1].py']
    assert [f for _, f, _ in new(":(glob)x.py", "--staged")] == [":(glob)x.py"]
    git("rm", "-q", "--cached", "--", ":(literal):(glob)x.py")
    assert [f for _, f, _ in new(":(glob)x.py", "--diff", "HEAD")] == [":(glob)x.py"]


def test_text_that_git_takes_for_binary(repo, new):
    (repo / "dump.sql").write_bytes("-- db_password = 'Xk9mQ2pLw8Zt'\r\n".encode("utf-16"))
    (repo / ".gitattributes").write_text("*.py binary\n")
    (repo / "b.py").write_text("eval(a)\n")
    git("add", ".")
    assert sorted(new("--staged")) == [("CS-INJ-001", "./b.py", 1), ("CS-SEC-007", "./dump.sql", 1)]


def test_minimum_severity(repo, new):
    (repo / "a.py").write_text("eval(a)\napp.run(debug=True)\n")
    git("add", ".")
    assert len(new("--staged")) == 2
    assert new("--staged", "-s", "HIGH") == [("CS-INJ-001", "./a.py", 1)]


def test_file_too_large_is_said(repo, capsys):
    (repo / "big.py").write_text("eval(a)\n" * 100)
    git("add", ".")
    assert main(["--staged", "--max-file-size", "100"]) == 0
    assert "big.py: larger than 100 bytes" in capsys.readouterr().err


def test_with_a_baseline(repo, new, capsys):
    (repo / "b.py").write_text("eval(a)\n")
    assert main([".", "--write-baseline", ".codesentry-baseline"]) == 0
    capsys.readouterr()
    (repo / "b.py").write_text("eval(a)\neval(b)\n")
    git("add", ".")
    assert new("--staged", "--baseline", ".codesentry-baseline") == [("CS-INJ-001", "./b.py", 2)]
    main(["--staged", "--baseline", ".codesentry-baseline"])
    assert capsys.readouterr().err == ""                        # the others did not go away


@pytest.mark.parametrize("args,text", [
    (["--diff", "nope"], '"nope" is not a branch, tag or commit here'),
    (["--diff", ""], '"" is not a branch'),                     # an empty variable in a CI
    (["--diff=--since=yesterday"], "is not a branch"),
    (["--diff", "orphan"], "no commit in common"),
])
def test_bad_reference_is_an_error_and_not_a_clean_result(repo, capsys, args, text):
    git("checkout", "-q", "--orphan", "orphan"); git("commit", "-qm", "x"); git("checkout", "-q", "main")
    assert main(args) == 2
    err = capsys.readouterr().err
    assert text in err and "fetch-depth: 0" in err


def test_partial_clone_without_the_old_version(repo, capsys):
    blob = git("rev-parse", "HEAD:old.py")
    (repo / "old.py").write_text("x = 1\n")
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).chmod(0o600)
    (repo / ".git" / "objects" / blob[:2] / blob[2:]).unlink()
    assert main(["--diff", "HEAD"]) == 2
    assert "partial clone" in capsys.readouterr().err


def test_outside_a_repository(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("GIT_CEILING_DIRECTORIES", str(tmp_path.parent))
    assert main([str(tmp_path), "--staged"]) == 2
    assert "not a git repository" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["--history"], ["--deps"], ["--write-baseline", "b"], ["https://github.com/a/b"],
                                  ["--site", "https://a.b", "--i-have-permission"], ["--diff", "main"]])
def test_options_that_do_not_go_with_it(repo, args):
    with pytest.raises(SystemExit) as exit_:
        main(["--staged", *args])
    assert exit_.value.code == 2


@pytest.mark.skipif(os.name == "nt", reason="the program is a shell script")
def test_runs_nothing_from_the_repository(repo, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside")
    program = outside / "program.sh"
    program.write_text(f'#!/bin/sh\necho ran >> "{outside}/RAN"\ncat\n')
    program.chmod(0o755)
    for key in ("core.fsmonitor", "filter.x.clean", "filter.x.smudge", "diff.x.textconv", "diff.external"):
        git("config", key, str(program))
    (repo / ".git" / "info" / "attributes").write_text("*.py filter=x diff=x\n")
    (repo / "old.py").write_text(SECRET + "eval(x)\neval(y)\n")
    assert main(["--diff", "HEAD"]) == 1 and main(["--staged"]) == 0
    assert not (outside / "RAN").exists()


@pytest.mark.skipif(os.name == "nt", reason="needs a shell for the hook")
@pytest.mark.parametrize("how", ["commit -qm two", "commit -qm two src/a.py", "commit -qam two"])
@pytest.mark.parametrize("linked", [False, True])
def test_as_a_real_pre_commit_hook(repo, monkeypatch, how, linked):
    """git gives the hook its own index (GIT_INDEX_FILE), which may not be the usual one, and in a linked
    worktree also GIT_DIR, which alone makes git take any folder for the root of the repository."""
    if linked:
        git("worktree", "add", "-q", "linked")
        monkeypatch.chdir("linked")
    os.mkdir("src")

    def change(text):
        for name in ("src/a.py", "b.py"):
            with open(name, "w") as fh:
                fh.write("eval(x)\n" + text)
        if how == "commit -qm two":
            git("add", ".")
    change(""); git("add", "."); git("commit", "-qm", "one")
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.parent.mkdir(exist_ok=True)
    hook.write_text(f"#!/bin/sh\nPYTHONPATH={shlex.quote(ROOT)} exec {shlex.quote(sys.executable)} "
                    "-m codesentry src --staged\n")
    hook.chmod(0o755)
    change("x = 1\n")
    git(*how.split())
    change("eval(y)\n")
    done = subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *how.split()], capture_output=True, text=True)
    out = done.stdout + done.stderr
    assert done.returncode == 1 and "Total: 1" in out and ("src/a.py:2" in out or "src\\a.py:2" in out)


@pytest.mark.skipif(os.name == "nt", reason="the runner has its own bash")
def test_action_script(repo):
    """The script inside action.yml, run as GitHub runs it."""
    with open(os.path.join(ROOT, "action.yml"), encoding="utf-8") as fh:
        script = fh.read().split("run: |\n")[1].replace("\n        ", "\n").strip() + "\n"
    (repo / "codesentry.py").write_text("raise SystemExit('the scanned folder was imported')\n")
    git("checkout", "-qb", "feature"); git("update-ref", "refs/remotes/origin/main", "main")
    (repo / "new file.py").write_text("eval(z)\n"); git("add", "."); git("commit", "-qm", "two")

    def run(**env):
        base = {"PATHS": ".", "ONLY_CHANGED": "false", "ARGS": "", "GITHUB_BASE_REF": "", "GITHUB_ACTION_PATH": ROOT}
        done = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
                              env={**os.environ, **base, **env}, capture_output=True, text=True)
        return done.returncode, done.stdout + done.stderr
    code, out = run()
    assert code == 1 and "Total: 4" in out
    code, out = run(ONLY_CHANGED="true", GITHUB_BASE_REF="main")
    assert code == 1 and "Total: 1" in out and "new file.py:1" in out
    code, out = run(ONLY_CHANGED="true")                         # a push has no base branch: all of it
    assert code == 1 and "Total: 4" in out
    code, out = run(PATHS="new file.py\nserver.key\n", ARGS="--min-severity=HIGH\n\n--format=json")
    assert code == 1 and out.count('"rule_id"') == 2

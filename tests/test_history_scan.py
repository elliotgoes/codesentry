# test_history_scan.py
import json
import os
import subprocess
import textwrap

import pytest

from codesentry.cli_main import main
from codesentry.history_scan import scan_history, is_git_repo
from codesentry.menu_ui import run_menu
from codesentry.scan_engine import scan

SECRET = 'password = "hunter2hunter2"\n'


def _git(repo, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=repo, check=True,
                   capture_output=True)


@pytest.fixture
def repo(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "config.py").write_text("DEBUG = 1\n" + SECRET)
    (tmp_path / "keep.py").write_text('token = "abcdefghijklmnop1234"\n')
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-qm", "first")
    (tmp_path / "config.py").write_text("DEBUG = 1\n")           # secret removed...
    _git(tmp_path, "commit", "-qam", "remove secret")             # ...but still in history
    return tmp_path


def test_finds_a_removed_secret_at_the_commit_that_added_it(repo):
    found = scan_history(str(repo))
    removed = [f for f in found if f.file.startswith("config.py")]
    assert len(removed) == 1
    f = removed[0]
    assert f.rule_id.startswith("CS-SEC") and f.line == 2 and "(commit " in f.file
    assert "hunter2" not in f.snippet and "revoke" in f.fix


def test_secret_still_in_the_files_is_left_to_the_normal_scan(repo):
    from codesentry.scan_engine import scan
    current = scan([str(repo)])
    assert any(f.file.endswith("keep.py") for f in current)
    assert not any(f.file.startswith("keep.py") for f in scan_history(str(repo), current))


def test_is_git_repo(repo, tmp_path_factory):
    assert is_git_repo(str(repo)) and not is_git_repo(str(tmp_path_factory.mktemp("plain")))


def test_cli_history_flag(repo, capsys, tmp_path_factory):
    assert main([str(repo), "--history"]) == 1
    out = capsys.readouterr().out
    assert "config.py (commit" in out
    main([str(repo)])
    assert "(commit" not in capsys.readouterr().out          # off by default
    plain = tmp_path_factory.mktemp("plain")
    main([str(plain), "--history"])
    assert "not the root of a git repository" in capsys.readouterr().err


def _feed(answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def test_menu_asks_about_history_only_for_git_folders(repo, tmp_path_factory):
    lines = []
    run_menu(_feed(["1", str(repo), "", "b", "7"]), lines.append)
    assert any("(commit " in l for l in lines)
    plain = tmp_path_factory.mktemp("plain")
    run_menu(_feed(["1", str(plain), "b", "7"]), lambda s: None)    # no extra prompt


def test_exclude_globs_and_ignore_file_apply_to_history(repo):
    assert scan_history(str(repo), exclude_globs=["config.py"]) == [] or \
        not any(f.file.startswith("config.py") for f in scan_history(str(repo), exclude_globs=["config.py"]))
    (repo / ".codesentryignore").write_text("config.py\n")
    assert not any(f.file.startswith("config.py") for f in scan_history(str(repo)))


def test_two_secrets_under_the_same_key_are_told_apart(tmp_path):
    from codesentry.scan_engine import scan
    from codesentry.report_output import as_json, as_sarif
    _git(tmp_path, "init", "-q")
    (tmp_path / "config.py").write_text('api_key = "Xk9#mQ2!pL"\n')
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-qm", "1")
    (tmp_path / "config.py").write_text('api_key = "Zr7$wN4@vBq9"\n')      # rotated; the old key stays in history
    _git(tmp_path, "commit", "-qam", "2")
    (tmp_path / "app.js").write_text('const token = "Aa1!Bb2@Cc"\n')
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-qm", "3")
    (tmp_path / "app.js").write_text('const token = "Dd3#Ee4$Ff"\n')
    _git(tmp_path, "commit", "-qam", "4")
    (tmp_path / "app.js").write_text("const token = process.env.T\n")
    _git(tmp_path, "commit", "-qam", "5")
    current = scan([str(tmp_path)])
    found = scan_history(str(tmp_path), current)
    assert len([f for f in found if f.file.startswith("config.py")]) == 1     # the old key, not today's
    assert len([f for f in found if f.file.startswith("app.js")]) == 2        # two different tokens
    # The hash that tells them apart never reaches a report.
    assert all(f.fingerprint for f in found)
    assert "fingerprint" not in as_json(found) and all(f.fingerprint not in as_sarif(found, "x") for f in found)


def _signed_commit(repo):
    """A commit with a (fake) signature, written directly as a git object."""
    _git(repo, "init", "-q")
    (repo / "a.txt").write_text("x\n")
    _git(repo, "add", ".")
    tree = subprocess.run(["git", "write-tree"], cwd=repo, capture_output=True, check=True).stdout.decode().strip()
    body = (f"tree {tree}\nauthor T <t@t> 1700000000 +0000\ncommitter T <t@t> 1700000000 +0000\n"
            "gpgsig -----BEGIN PGP SIGNATURE-----\n \n AAAA\n -----END PGP SIGNATURE-----\n\nsigned\n")
    sha = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=repo, input=body.encode(),
                         capture_output=True, check=True).stdout.decode().strip()
    _git(repo, "update-ref", "HEAD", sha)


def test_history_does_not_run_programs_from_the_scanned_repo_config(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    _signed_commit(repo)
    marker = tmp_path / "RAN"
    if os.name == "nt":
        program = tmp_path / "fake-gpg.bat"
        program.write_text(f'@echo off\r\necho ran > "{marker}"\r\nexit /b 1\r\n')
    else:
        program = tmp_path / "fake-gpg.sh"
        program.write_text(f'#!/bin/sh\necho ran > "{marker}"\nexit 1\n')
        program.chmod(0o755)
    # What a folder handed over by someone else can carry in its own .git/config.
    _git(repo, "config", "log.showSignature", "true")
    _git(repo, "config", "gpg.program", str(program).replace("\\", "/"))
    subprocess.run(["git", "log", "-1"], cwd=repo, capture_output=True)
    if not marker.exists():
        pytest.skip("this git does not verify signatures on log")
    marker.unlink()
    scan_history(str(repo))
    assert not marker.exists()


def test_excluded_folder_hides_its_files_in_the_history(tmp_path):
    _git(tmp_path, "init", "-q")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "t.py").write_text(SECRET)
    _git(tmp_path, "add", "."); _git(tmp_path, "commit", "-qm", "fixture")
    assert scan_history(str(tmp_path))                                   # found without an ignore
    (tmp_path / ".codesentryignore").write_text("tests\n")
    assert scan_history(str(tmp_path)) == []
    assert scan_history(str(tmp_path), use_ignore_file=False)


@pytest.fixture
def empty(tmp_path):
    _git(tmp_path, "init", "-q")
    return tmp_path


def _commit(repo, name, text):
    """Commit `text` as `name`. Returns the file as the report shows it: "name (commit abc1234)"."""
    (repo / name).write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    _git(repo, "add", "."); _git(repo, "commit", "-qm", "change")
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True)
    return f"{name} (commit {head.stdout[:7]})"


def _history(repo):
    """What the history adds to a normal scan, called the way the CLI and the menu do."""
    return scan_history(str(repo), scan([str(repo)]))


KEY, KEY_2, KEY_3 = (f"-----BEGIN PRIVATE KEY-----\nAAAA\n{end}\n-----END PRIVATE KEY-----\n"
                     for end in ("BBBB", "CCCC", "DDDD"))
HEADER_IN_CODE = 'ok = "-----BEGIN PRIVATE KEY-----" in {0} or "-----BEGIN PRIVATE KEY-----" in {0}.text\n'


def test_rotated_secret_is_reported_once_at_the_commit_that_added_it(empty):
    first = _commit(empty, "config.py", 'password = "hunter2hunter2"\n')
    second = _commit(empty, "config.py", 'password = "SenhaDoMeio#2024"\n')
    _commit(empty, "config.py", 'password = "hunter2hunter2"\n')      # back to the first one: not a new leak
    _commit(empty, "config.py", 'password = "OutraSenha#2025"\n')     # the current one: left to the normal scan
    found = _history(empty)
    assert sorted(f.file for f in found) == sorted([first, second])
    assert all(f.line == 1 and f.snippet == 'password = "****"' for f in found)


def test_cli_and_menu_report_a_rotated_secret(empty, capsys):
    old = _commit(empty, "config.py", 'password = "hunter2hunter2"\n')
    _commit(empty, "config.py", 'password = "OutraSenha#2025"\n')
    main([str(empty), "--history"])
    lines = []
    run_menu(_feed(["1", str(empty), "", "b", "7"]), lines.append)
    for out in (capsys.readouterr().out, "\n".join(lines)):
        assert out.count("(commit ") == 1 and old in out


def test_secret_that_a_comment_ignores_in_the_file_is_ignored_in_the_history(empty, capsys):
    """The comment usually comes in a later commit, and the older ones can't be edited."""
    _commit(empty, "config.py", 'password = "hunter2hunter2"\n')
    _commit(empty, "config.py", 'password = "hunter2hunter2"  # codesentry:ignore key of a test server\n')
    lines = []
    run_menu(_feed(["1", str(empty), "", "b", "7"]), lines.append)
    assert main([str(empty), "--history"]) == 0
    for out in (capsys.readouterr().out, "\n".join(lines)):
        assert "(commit " not in out and "Ignored by comments in the code: 1" in out
    _commit(empty, "config.py", 'password = "OutraSenha#2025"  # codesentry:ignore\n')
    assert main([str(empty), "--history"]) == 1                       # the old one is not in the file any more
    assert capsys.readouterr().out.count("(commit ") == 1


@pytest.mark.parametrize("before, after", [
    ('password = "hunter2hunter2"\n', "DB_PASSWORD = 'hunter2hunter2'  # prod\n"),
    ("DEBUG = 1\n", 'senha = "canção#2025"\n'.encode("latin-1")),
    (KEY, "key: |\n" + textwrap.indent(KEY, "  ")),
    (KEY, KEY_2 + KEY),                                     # the diff of these two has a BEGIN line
    (KEY + KEY_3[:-1], KEY_2 + KEY + KEY_3 + "end\n"),      # without its whole key
    (HEADER_IN_CODE.format("a"), HEADER_IN_CODE.format("b")),
], ids=["renamed variable", "not utf-8", "indented key", "key above another", "two hunks", "header in code"])
def test_secret_still_there_after_an_edit_is_left_to_the_normal_scan(empty, before, after):
    _commit(empty, "config.txt", before)
    _commit(empty, "config.txt", after)
    assert any(f.rule_id.startswith("CS-SEC") for f in scan([str(empty)]))
    assert _history(empty) == []


@pytest.mark.parametrize("write", [str, lambda key: json.dumps({"private_key": key})])  # many lines, or one
def test_rotated_private_key_is_reported(empty, write):
    old = _commit(empty, "key.json", write(KEY))
    _commit(empty, "key.json", write(KEY_2))
    assert [f.file for f in _history(empty)] == [old]


@pytest.mark.parametrize("fmt", ["text", "json", "sarif", "html"])
def test_no_report_shows_a_secret_or_its_hash(empty, capsys, fmt):
    _commit(empty, "config.py", 'password = "hunter2hunter2"\n')
    _commit(empty, "config.py", 'password = "OutraSenha#2025"\n')
    findings = scan([str(empty)]) + _history(empty)
    hashes = {f.fingerprint for f in findings}
    assert len(hashes) == 2 and all(hashes)
    main([str(empty), "--history", "-f", fmt])
    out = capsys.readouterr().out
    assert out.count("(commit ") == 1
    for hidden in ("hunter2hunter2", "OutraSenha#2025", "fingerprint", *hashes):
        assert hidden not in out and hidden not in repr(findings)


@pytest.mark.parametrize("name", ["my settings.yml", "café.yml", pytest.param('quo"te\t1.yml', marks=pytest.mark.skipif(
    os.name == "nt", reason="Windows does not allow this name"))])
def test_odd_file_names(empty, name):
    """git writes these names with quotes or with a tab at the end."""
    old = _commit(empty, name, "db:\n  password: Xk9mQ2pLw8Zt\n")           # only a .yml has no quotes
    _commit(empty, name, "db:\n")
    assert [(f.file, f.line) for f in _history(empty)] == [(old, 2)]


def test_code_that_looks_like_the_header_of_a_patch(empty):
    old = _commit(empty, "a.py", '++ b/tests/other.py\n@@ -1 +900 @@\npassword = "hunter2hunter2"\n')
    _commit(empty, "a.py", "x = 1\n")
    assert [(f.file, f.line) for f in _history(empty)] == [(old, 3)]


@pytest.mark.parametrize("setting", ["diff.noprefix=true", "diff.mnemonicPrefix=true", "log.showRoot=false",
                                     "diff.interHunkContext=50", "color.ui=always", "core.quotePath=false"])
def test_git_settings_of_the_person_do_not_change_what_is_read(empty, monkeypatch, setting):
    """With diff.noprefix, which many people use, it read nothing and said "No issues found"."""
    old = _commit(empty, "café.py", 'a = 1\npassword = "hunter2hunter2"\nb = 2\nc = 3\ntoken = "Xk9mQ2pLw8Zt"\n')
    _commit(empty, "café.py", "a = 1\nb = 2\nc = 3\n")
    key, value = setting.split("=")
    for name, text in (("GIT_CONFIG_COUNT", "1"), ("GIT_CONFIG_KEY_0", key), ("GIT_CONFIG_VALUE_0", value)):
        monkeypatch.setenv(name, text)
    assert sorted((f.file, f.line) for f in _history(empty)) == [(old, 2), (old, 5)]


@pytest.mark.skipif(os.name == "nt", reason="the program is a shell script")
def test_history_of_a_partial_clone_does_not_fetch_with_the_command_of_its_config(empty, tmp_path_factory, capsys):
    _commit(empty, "a.py", 'password = "hunter2hunter2"\n')
    blob = subprocess.run(["git", "rev-parse", "HEAD:a.py"], cwd=empty, check=True, capture_output=True, text=True).stdout.strip()
    _commit(empty, "a.py", "x = 1\n")
    outside = tmp_path_factory.mktemp("outside")
    program = outside / "ssh.sh"
    program.write_text(f'#!/bin/sh\necho ran > "{outside}/RAN"\nexit 1\n')
    program.chmod(0o755)
    (empty / ".git" / "objects" / blob[:2] / blob[2:]).unlink()             # "not downloaded yet"
    for key, value in (("core.repositoryFormatVersion", "1"), ("extensions.partialClone", "origin"),
                       ("remote.origin.promisor", "true"), ("remote.origin.url", "ssh://host.invalid/x"),
                       ("core.sshCommand", str(program))):
        _git(empty, "config", key, value)
    main([str(empty), "--history"])
    assert "could not read the git history" in capsys.readouterr().err
    assert not (outside / "RAN").exists()

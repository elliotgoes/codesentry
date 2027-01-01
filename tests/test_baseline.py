# test_baseline.py
# --write-baseline accepts the findings of today; --baseline reports only what came later.
import json
import os
import shutil
import subprocess
import sys

import pytest

from codesentry.cli_main import main
from codesentry.scan_engine import scan

OLD, NEW = "Xk9mQ2pLw8Zt", "Rt7vB3nHy5Qs"
CODE = f"import os\npassword = '{OLD}'\nos.system(cmd)\n"
NAME = ".codesentry-baseline"


def _key_file(body):
    return "-----BEGIN PRIVATE KEY-----\n" + body * 16 + "\n-----END PRIVATE KEY-----\n"


@pytest.fixture
def project(tmp_path, monkeypatch, capsys):
    root = tmp_path / "project"
    root.mkdir()
    (root / "app.py").write_text(CODE)
    (root / "server.key").write_text(_key_file("MIIB"))
    (root / "settings.yml").write_text("debug: true\n")
    monkeypatch.chdir(root)
    assert main([".", "--write-baseline", NAME]) == 0           # all of it was accepted
    assert f"Accepted in {NAME}: 4" in capsys.readouterr().out
    return root


def _new(capsys, *args):
    code = main([*(args or (".",)), "--baseline", NAME, "-f", "json"])
    found = [(f["rule_id"], f["line"]) for f in json.loads(capsys.readouterr().out)]
    assert code == (1 if found else 0)
    return found


def test_only_what_is_new_is_reported(project, capsys):
    assert _new(capsys) == []
    (project / "app.py").write_text(CODE + "eval(x)\n")
    assert _new(capsys) == [("CS-INJ-001", 4)]


def test_the_line_number_does_not_matter(project, capsys):
    (project / "app.py").write_text("# a comment\n\n\n" + CODE.replace("os.system", "    os.system"))
    assert _new(capsys) == []


def test_one_more_of_the_same_is_new(project, capsys):
    (project / "app.py").write_text(CODE + "x = 1\nos.system(cmd)\n")
    assert _new(capsys) == [("CS-INJ-002", 5)]


def test_a_secret_changed_in_place_is_new(project, capsys):
    (project / "app.py").write_text(CODE.replace(OLD, NEW))
    assert _new(capsys) == [("CS-SEC-007", 2)]
    (project / "app.py").write_text(CODE)
    (project / "server.key").write_text(_key_file("MIIC"))
    assert _new(capsys) == [("CS-SEC-002", 1)]


def test_the_file_gives_no_secret_away(project):
    data = json.loads((project / NAME).read_text())
    assert all(OLD[i:i + 4] not in (project / NAME).read_text() for i in range(len(OLD) - 3))
    hashes = [e["secret_hash"] for e in data["findings"] if "secret_hash" in e]
    assert len(hashes) == 2 and all(len(h) == 4 for h in hashes)         # 16 bits: too few to confirm a guess


def test_the_file_is_not_a_finding_itself(project, capsys):
    (project / "other.json").write_text((project / NAME).read_text())
    found = [f.file for f in scan(["."])]
    assert not any(NAME in file for file in found)
    assert any("other.json" in file for file in found)                   # as .json its snippets are read as code
    assert main([".", "--write-baseline", "other.json"]) == 0            # but never when it is the baseline
    assert "other.json" not in (project / "other.json").read_text()


def test_any_copy_of_the_project_from_any_folder(project, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    copy = tmp_path / "somewhere" / "else"
    shutil.copytree(project, copy)
    for args in ((".",), ("project",), (str(project),)):
        where = project / NAME if args != (".",) else copy / NAME
        monkeypatch.chdir(copy if args == (".",) else tmp_path)
        assert main([*args, "--baseline", str(where)]) == 0, args
        assert ": 4" in capsys.readouterr().out


def test_written_again_changes_only_what_changed(project):
    before = (project / NAME).read_text()
    assert main([".", "--write-baseline", NAME]) == 0
    assert (project / NAME).read_text() == before
    (project / "app.py").write_text(CODE + "eval(x)\n")
    assert main([".", "--write-baseline", NAME]) == 0
    after = (project / NAME).read_text()
    assert set(before.splitlines()) <= set(after.splitlines()) and "CS-INJ-001" in after


def test_says_when_accepted_findings_are_gone(project, capsys):
    (project / "server.key").unlink()
    assert main([".", "--baseline", NAME]) == 0
    assert f"1 of the findings accepted in {NAME} did not come up now" in capsys.readouterr().err


@pytest.mark.parametrize("text", ["", "[]", "{}", "x = 1", '{"salt": "zz", "findings": []}', '{"salt": "00", "findings": [1]}'])
def test_another_file_is_refused_and_left_alone(project, capsys, text):
    other = project / "notes.txt"
    other.write_text(text)
    for option in ("--baseline", "--write-baseline"):
        assert main([".", option, "notes.txt"]) == 2
        assert "not a baseline" in capsys.readouterr().err
    assert other.read_text() == text


def test_missing_file_and_bad_place(project, capsys):
    assert main([".", "--baseline", "nope"]) == 2 and "could not read" in capsys.readouterr().err
    assert main([".", "--write-baseline", "no/such/folder"]) == 2 and "folder not found" in capsys.readouterr().err
    assert main([".", "--write-baseline", "."]) == 2 and "it is a folder" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main([".", "--baseline", NAME, "--write-baseline", NAME])


def test_history(project, capsys):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], check=True, capture_output=True)
    git("init", "-q")
    git("add", "app.py")
    git("commit", "-qm", "one")
    (project / "app.py").write_text(CODE.replace(OLD, NEW))
    git("commit", "-qam", "two")
    assert _new(capsys, ".", "--history") == [("CS-SEC-007", 2)]         # the old one was accepted
    assert main([".", "--history", "--write-baseline", NAME]) == 0
    capsys.readouterr()
    (project / "app.py").write_text("import os\n")
    git("commit", "-qam", "three")
    assert _new(capsys, ".", "--history") == []                          # both stay in the history, both known


@pytest.mark.skipif(sys.platform != "linux", reason="other systems do not allow such names")
def test_file_name_that_is_not_utf8(project, capsys):
    with open(os.fsencode(project) + b"/caf\xe9.py", "w") as fh:
        fh.write("eval(x)\n")
    assert main([".", "--write-baseline", NAME]) == 0
    capsys.readouterr()
    assert main([".", "--baseline", NAME]) == 0
    assert ": 5" in capsys.readouterr().out

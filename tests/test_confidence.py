# test_confidence.py
# Confidence says how sure a finding is; severity says how bad it would be. Less sure findings go
# further down in the list and can be left out with --min-confidence, but they are never hidden.
import json

import pytest

from codesentry.cli_main import main
from codesentry.report_output import as_html, as_sarif, as_text
from codesentry.rules_db import RULES, SEVERITY_ORDER
from codesentry.scan_engine import is_test_or_example, scan, scan_file

STRONG, WEAK = "password = 'Xk9mQ2pLw8Zt'\n", "password = 'correcthorse'\n"


@pytest.mark.parametrize("line,confidence", [
    (STRONG, "HIGH"),
    (WEAK, "MEDIUM"),
    ("url = 'https://app:Xk9mQ2pLw8@db.internal/x'\n", "HIGH"),
    ("url = 'https://app:swordfish@db.internal/x'\n", "MEDIUM"),
    ("requests.get(u, verify=False)\n", "HIGH"),      # the line itself is the mistake
    ("eval(x)\n", "MEDIUM"),                           # it depends on x
    ("app.run(host='0.0.0.0')\n", "LOW"),              # a place to look at
])
def test_levels(tmp_path, line, confidence):
    (tmp_path / "app.py").write_text(line)
    assert [f.confidence for f in scan_file(str(tmp_path / "app.py"))] == [confidence]


@pytest.mark.parametrize("path", [
    "tests/app.py", "src/test/java/App.java", "pkg/testdata/a.json", "MyApp.Tests/Login.cs", "integration-tests/a.js",
    "test_login.py", "login_test.go", "login.test.ts", "login.spec.js", "login_spec.rb", "conftest.py",
    "src/LoginTest.java", "src/LoginTests.cs", "src/TestLogin.java", "src/LoginTestCase.php", "src/LoginIT.java",
    "examples/app.py", "docs/conf.py", "README.md", "guide/setup.rst", ".env.example", "config.sample.json",
    "tests\\windows\\app.py",
])
def test_tests_examples_and_documentation(path):
    assert is_test_or_example(path)


@pytest.mark.parametrize("path", [
    "", "app.py", "src/main/java/App.java", "contest/app.py", "latest/app.py", "attestation.go", "docker/app.yml",
    "src/Latest.java", "src/Contest.java", "src/Testament.java", "AUDIT.py", "unit.py", ".env", "config.json",
    "protest/app.py", "specification.py", "documents.py",
])
def test_everything_else(path):
    assert not is_test_or_example(path)


def test_one_level_down_in_tests_and_still_reported(tmp_path):
    for folder in ("src", "tests"):
        (tmp_path / folder).mkdir()
        (tmp_path / folder / "a.py").write_text(STRONG)
        (tmp_path / folder / "b.py").write_text(WEAK)
    found = scan([str(tmp_path)])
    assert [(f.file[len(str(tmp_path)) + 1:].replace("\\", "/"), f.severity, f.confidence) for f in found] == [
        ("src/a.py", "HIGH", "HIGH"), ("src/b.py", "HIGH", "MEDIUM"),
        ("tests/a.py", "HIGH", "MEDIUM"), ("tests/b.py", "HIGH", "LOW")]


def test_folders_above_the_scanned_one_do_not_count(tmp_path, monkeypatch):
    app = tmp_path / "tests" / "app"
    app.mkdir(parents=True)
    (app / "a.py").write_text(STRONG)
    assert [f.confidence for f in scan([str(app)])] == ["HIGH"]
    assert [f.confidence for f in scan([str(app / "a.py")])] == ["HIGH"]
    monkeypatch.chdir(tmp_path)                     # but a path typed by hand counts as it is
    assert [f.confidence for f in scan(["tests/app"])] == ["MEDIUM"]
    assert [f.confidence for f in scan(["tests/app/a.py"])] == ["MEDIUM"]
    assert [f.confidence for f in scan(["."])] == ["MEDIUM"]


def test_cut_by_level(tmp_path, capsys):
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "a.py").write_text(STRONG)
    assert main([str(tmp_path), "-f", "json"]) == 1         # nothing is hidden unless it is asked for
    assert [f["confidence"] for f in json.loads(capsys.readouterr().out)] == ["MEDIUM"]
    assert main([str(tmp_path), "--min-confidence", "medium"]) == 1
    capsys.readouterr()
    assert main([str(tmp_path), "--min-confidence", "high"]) == 0
    assert "No issues found" in capsys.readouterr().out


def test_reports_say_the_confidence(tmp_path):
    (tmp_path / "a.py").write_text(WEAK)
    found = scan([str(tmp_path)])
    assert "confidence: MEDIUM" in as_text(found) and "confidence: MEDIUM" in as_html(found, "1")
    run = json.loads(as_sarif(found, "1"))["runs"][0]
    assert run["results"][0]["properties"] == {"confidence": "MEDIUM"}
    precision = {r["id"]: r["properties"]["precision"] for r in run["tool"]["driver"]["rules"]}
    assert precision["CS-SEC-001"] == "high" and precision["CS-INJ-001"] == "medium" and precision["CS-XXE-002"] == "low"


def test_every_rule_has_a_known_level():
    assert {r.confidence for r in RULES} == set(SEVERITY_ORDER)

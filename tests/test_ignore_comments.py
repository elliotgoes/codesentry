# test_ignore_comments.py
# An ignore comment can carry a reason and a last day, and can sit on the line above. What it
# silences is counted in the report instead of disappearing.
import time
from datetime import date

import pytest

from codesentry import scan_engine
from codesentry.cli_main import main
from codesentry.report_output import as_html, as_text, ignored_summary
from codesentry.scan_engine import scan

LINE = "password = 'Xk9mQ2pLw8Zt'"


@pytest.fixture(autouse=True)
def today(monkeypatch):
    monkeypatch.setattr(scan_engine, "_today", lambda: date(2027, 3, 10))


def _scan(tmp_path, text, name="app.py"):
    (tmp_path / name).write_text(text, encoding="utf-8")
    ignored = []
    return scan([str(tmp_path)], ignored=ignored), ignored


@pytest.mark.parametrize("comment", [
    "# codesentry:ignore until=2027-03-10",                         # the last day still counts
    "# codesentry:ignore[CS-SEC-007] until=2027-06-01 revoked key",
    "# codesentry:ignore[CS-SEC-007] revoked key, until=2027-06-01.",
    "# codesentry:ignore until = 2027-06-01",
    "# codesentry:ignore until: 2027-06-01",
    "# codesentry:ignore until 2027-06-01",
    "# nosec until=2027-06-01, then it goes",
    "# codesentry:ignore wait until the new server is up",           # a reason, not a date
])
def test_still_valid(tmp_path, comment):
    found, ignored = _scan(tmp_path, f"{LINE}  {comment}\n")
    assert found == [] and [i.finding.rule_id for i in ignored] == ["CS-SEC-007"]


@pytest.mark.parametrize("comment", [
    "# codesentry:ignore until=2027-03-09",
    "# codesentry:ignore[CS-SEC-007] until=2020-01-01 soon",
    "# nosec until: 2020-01-01",
    "# codesentry:ignore until=2027-13-45",                         # a typo must not silence it for good
    "# codesentry:ignore until=20270601",
    "# codesentry:ignore until=01/06/2027",
    "# codesentry:ignore until=",
    "# codesentry:ignore until=soon",
])
def test_over_or_unreadable_date_brings_the_finding_back(tmp_path, comment):
    found, ignored = _scan(tmp_path, f"{LINE}  {comment}\n")
    assert [f.rule_id for f in found] == ["CS-SEC-007"] and ignored == []
    assert "ignore comment no longer counts" in found[0].fix


def test_reason_and_end_are_kept(tmp_path):
    _, ignored = _scan(tmp_path, f"{LINE}  # codesentry:ignore[CS-SEC-007] until=2027-06-01 - revoked key\n")
    assert [(i.until, i.reason) for i in ignored] == [("2027-06-01", "revoked key")]
    _, ignored = _scan(tmp_path, f"const {LINE}; /* codesentry:ignore: old key */ run()\n", "app.js")
    assert [i.reason for i in ignored if i.finding.file.endswith(".js")] == ["old key"]


@pytest.mark.parametrize("above,name", [
    ("# codesentry:ignore", "a.py"),
    ("    # codesentry:ignore[CS-SEC-007] fixture", "a.py"),
    ("// codesentry:ignore[cs-sec-007] until=2027-06-01", "a.js"),
    ("/* codesentry:ignore */", "a.js"),
    ("<!-- codesentry:ignore fixture -->", "a.html"),
    ("-- codesentry:ignore", "a.sql"),
    ("# codesentry:ignore[CS-SEC-007]\n# codesentry:ignore[CS-INJ-001]", "a.py"),      # one comment per rule
])
def test_comment_on_the_line_above(tmp_path, above, name):
    found, ignored = _scan(tmp_path, f"{above}\n{LINE}\n", name)
    assert found == [] and len(ignored) == 1


@pytest.mark.parametrize("before", [
    "# codesentry:ignore\n\n",                                       # not right above
    "x = 1  # codesentry:ignore\n",                                  # it is about its own line
    "/* codesentry:ignore */ run();\n",
    "# a line such as codesentry:ignore silences the next one\n",    # text about the marker
    "# nosec\n",                                                     # Bandit gives this one no meaning
    "# codesentry:ignore[CS-INJ-001]\n",
    "# codesentry:ignore until=2020-01-01\n",
    "# codesentry:ignored\n",
])
def test_line_above_that_does_not_count(tmp_path, before):
    found, _ = _scan(tmp_path, f"{before}{LINE}\n", "a.js")
    assert [f.rule_id for f in found] == ["CS-SEC-007"]


def test_the_line_below_is_not_silenced_by_a_comment_at_the_end_of_this_one(tmp_path):
    found, ignored = _scan(tmp_path, f"{LINE}  # codesentry:ignore\n{LINE}\n")
    assert [f.line for f in found] == [2] and [i.finding.line for i in ignored] == [1]


def test_reports_count_what_was_silenced(tmp_path, capsys):
    found, ignored = _scan(tmp_path, f"{LINE}  # codesentry:ignore until=2027-06-01 <b>old</b>\n{LINE}  # nosec\n")
    line = "Ignored by comments in the code: 2 (1 without a reason)"
    assert ignored_summary(ignored) == line and as_text(found, [line]) == f"No issues found.\n{line}"
    page = as_html(found, "1", ignored=ignored)
    assert "until 2027-06-01" in page and "&lt;b&gt;old" in page and "<b>old" not in page
    assert as_text([]) == "No issues found." and "ignore" not in as_html([], "1")

    assert main([str(tmp_path)]) == 0
    out = capsys.readouterr()
    assert line in out.out and out.err == ""
    assert main([str(tmp_path), "-f", "json"]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == "[]" and line in out.err
    assert main([str(tmp_path), "-f", "html"]) == 0
    assert line in capsys.readouterr().out
    assert main([str(tmp_path), "-f", "json", "--min-severity", "HIGH", "--min-confidence", "HIGH"]) == 0
    assert line in capsys.readouterr().err


def test_what_the_levels_cut_is_not_counted(tmp_path, capsys):
    (tmp_path / "a.py").write_text("app.run(host='0.0.0.0')  # codesentry:ignore\n")
    assert main([str(tmp_path)]) == 0 and "Ignored" in capsys.readouterr().out
    assert main([str(tmp_path), "-s", "HIGH"]) == 0 and "Ignored" not in capsys.readouterr().out
    assert main([str(tmp_path), "--min-confidence", "HIGH"]) == 0 and "Ignored" not in capsys.readouterr().out


def test_thousands_of_ignore_comments_scan_in_linear_time(tmp_path):
    (tmp_path / "a.py").write_text(f"# codesentry:ignore {LINE}\n" * 15_000)
    start = time.perf_counter()
    ignored = []
    assert scan([str(tmp_path)], ignored=ignored) == [] and len(ignored) == 15_000
    assert time.perf_counter() - start < 10

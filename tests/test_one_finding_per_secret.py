# test_one_finding_per_secret.py
# Several rules can see the same secret. It is reported once, by the rule that knows it best.
import pytest

from codesentry.cli_main import main
from codesentry.scan_engine import scan_file
from tests.test_tokens import HEX, MIXED, _tok

GH = _tok("ghp", "_", MIXED[:36])
AWS = _tok("AKIA", "5XQ2ZK7WM3NPLRTB")
JWT = _tok("eyJ", "hbGciOiJIUzI1NiJ9.", "eyJ", "zdWIiOiIxMjM0NTYifQ.", MIXED[:43])


def _hits(tmp_path, line, name="a.py"):
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    return [(h.rule_id, h.severity) for h in scan_file(str(tmp_path / name))]


@pytest.mark.parametrize("line,name,hits", [
    (f'token = "{GH}"', "a.py", [("CS-SEC-003", "HIGH")]),
    (f"API_TOKEN={GH}", ".env", [("CS-SEC-003", "HIGH")]),
    (_tok('api_key: "dapi', HEX[:32], '"'), "a.yml", [("CS-SEC-039", "HIGH")]),
    (f"'token' => '{GH}',", "a.php", [("CS-SEC-003", "HIGH")]),
    # the known place wins over the name
    ('db_password = "postgres://app:Xk9mQ2pLw8@db.internal/x"', "a.py", [("CS-SEC-008", "HIGH")]),
    # the known format wins over the known place
    (f"url = https://oauth2:{GH}@git.internal/x", "a.txt", [("CS-SEC-003", "HIGH")]),
    # the same severity as the finding that is left out
    ('auth = {"Authorization": "Basic YWRtaW46WGs5bVEycEx3OA=="}', "a.py", [("CS-SEC-021", "HIGH")]),
    (f'token = "{JWT}"', "a.py", [("CS-SEC-006", "HIGH")]),
    (f'x = "{JWT}"', "a.py", [("CS-SEC-006", "MEDIUM")]),
])
def test_reported_once_by_the_most_specific_rule(tmp_path, line, name, hits):
    assert _hits(tmp_path, line, name) == hits


def test_different_secrets_in_one_line_are_all_reported(tmp_path):
    line = f'run("{AWS}", "{GH}", password="Sup3rS3cretPw99", token="{GH[::-1]}")'
    assert [h[0] for h in _hits(tmp_path, line)] == ["CS-SEC-001", "CS-SEC-003", "CS-SEC-007", "CS-SEC-007"]
    # one value that holds two known keys: both are reported, the value itself is not
    assert [h[0] for h in _hits(tmp_path, f'token = "{AWS}:{GH}"')] == ["CS-SEC-001", "CS-SEC-003"]


def test_silencing_the_rule_that_was_shown_is_enough(tmp_path):
    assert _hits(tmp_path, f'token = "{GH}"  # codesentry:ignore[CS-SEC-003]') == []
    assert _hits(tmp_path, f'token = "{GH}"  # codesentry:ignore[CS-SEC-007]') == [("CS-SEC-003", "HIGH")]


def test_min_severity_and_fail_on_see_what_they_saw_before(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f'token = "{JWT}"\n')
    assert main([str(tmp_path), "-s", "HIGH"]) == 1
    assert "CS-SEC-006" in capsys.readouterr().out

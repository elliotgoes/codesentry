# test_masking.py
# No finding shows a secret: not the one of its own rule, nor another one in the same line.
import pytest

from codesentry.report_output import as_html, as_json, as_sarif, as_text
from codesentry.scan_engine import scan_file
from tests.test_extra_rules import CASES
from tests.test_tokens import TOKENS, _tok

KEY = _tok("AKIA", "5XQ2ZK7WM3NPLRTB")


def _hits(tmp_path, line, name="a.py"):
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    return scan_file(str(tmp_path / name))


@pytest.mark.parametrize("line,name", [
    (f'eval(run("{KEY}"))', "a.py"),
    (f'subprocess.run("deploy --key {KEY}", shell=True)', "a.py"),
    (f'el.innerHTML = "<a data-k={KEY}>" + name;', "a.js"),
    (f'eval(x)  # {KEY} codesentry:ignore[CS-SEC-001]', "a.py"),      # silenced, and still hidden
])
def test_other_findings_of_the_line_hide_the_secret(tmp_path, line, name):
    hits = _hits(tmp_path, line, name)
    assert any(not h.rule_id.startswith("CS-SEC") for h in hits)
    assert all(KEY not in h.snippet and "AKIA****" in h.snippet for h in hits)
    for report in (as_text(hits), as_json(hits), as_html(hits, "1"), as_sarif(hits, "1")):
        assert KEY not in report


def test_all_the_secrets_of_a_line_are_hidden(tmp_path):
    gh = _tok("ghp", "_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")
    hits = _hits(tmp_path, f'eval(f("{KEY}", "{gh}", password="Sup3rS3cretPw99"))')
    assert {h.rule_id for h in hits} == {"CS-INJ-001", "CS-SEC-001", "CS-SEC-003", "CS-SEC-007"}
    line = next(h.snippet for h in hits if h.rule_id == "CS-INJ-001")
    assert line == 'eval(f("AKIA****", "ghp_****", password="****"))'


def test_private_key_in_one_line(tmp_path):
    body = _tok("MIIEpAIBAAKCAQEA", "x9f8a7b6c5d4e3f2")
    for tail in (_tok("-----END RSA ", "PRIVATE KEY-----") + "')", ""):
        hits = _hits(tmp_path, _tok("eval('-----BEGIN RSA ", "PRIVATE KEY-----") + "\\n" + body + "\\n" + tail)
        assert {h.rule_id for h in hits} == {"CS-INJ-001", "CS-SEC-002"}
        assert all(body[:12] not in h.snippet for h in hits)
        assert next(h.snippet for h in hits if h.rule_id == "CS-INJ-001").startswith("eval('****")


def test_secret_cut_by_the_end_of_the_snippet(tmp_path):
    for pad in range(95, 125):
        hits = _hits(tmp_path, "eval(" + "x" * pad + f", '{KEY}')")
        assert all(KEY[4:8] not in h.snippet for h in hits)


def test_value_inside_another_is_hidden_as_a_whole(tmp_path):
    """The value of api_token is the whole text, and the AWS key is only its middle."""
    hits = _hits(tmp_path, 'eval(api_token="Zx9Kq7:' + KEY + ':Wv3Bn5")')
    assert {h.rule_id for h in hits} == {"CS-INJ-001", "CS-SEC-001"}
    line = next(h.snippet for h in hits if h.rule_id == "CS-INJ-001")
    assert line == 'eval(api_token="****")'


SECRET_LINES = [(c[1], c[2].rstrip("\n")) for c in CASES if c[0].startswith("CS-SEC")]
SECRET_LINES += [("a.py", f'x("{_tok(*t[1:])}")') for t in TOKENS]


@pytest.mark.parametrize("name,line", SECRET_LINES)
def test_every_secret_rule_hides_its_secret_in_a_line_with_eval(tmp_path, name, line):
    alone = [h for h in _hits(tmp_path, line, name) if h.rule_id.startswith("CS-SEC")]
    assert alone
    for h in _hits(tmp_path, "eval(x); " + line, "a.py"):
        longest = max(line.replace('"', " ").replace("'", " ").replace("=", " ").split(), key=len)
        if name == "a.py" and len(longest) > 20:
            assert longest not in h.snippet

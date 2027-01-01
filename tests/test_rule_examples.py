# test_rule_examples.py
# The pairs of rules_examples.py: each rule reports its bad line, and no rule reports the right one.
# The secret rules have no bad line there: test_tokens.py and test_extra_rules.py assemble theirs.
import json

import pytest

from codesentry.report_output import as_html, as_sarif
from codesentry.rules_db import RULES
from codesentry.rules_examples import EXAMPLES, SECRET_FROM_OUTSIDE, right_way
from codesentry.scan_engine import scan

PAIRS = [(rule_id, kind, *pair) for rule_id, kinds in EXAMPLES.items() for kind, pair in kinds.items()]
BY_ID = {r.id: r for r in RULES}


def _scan(tmp_path, kind, line):
    (tmp_path / f"app{kind}").write_text(line + "\n", encoding="utf-8")
    return scan([str(tmp_path)])


def test_every_rule_has_an_example():
    assert set(EXAMPLES) == {r.id for r in RULES if not r.secret}


@pytest.mark.parametrize("rule_id,kind,bad,good", PAIRS, ids=[f"{p[0]}{p[1]}" for p in PAIRS])
def test_bad_line_is_reported_and_the_right_way_is_not(tmp_path, rule_id, kind, bad, good):
    assert rule_id in {f.rule_id for f in _scan(tmp_path, kind, bad)}
    assert _scan(tmp_path, kind, good) == []


@pytest.mark.parametrize("kind,line", SECRET_FROM_OUTSIDE.items())
def test_reading_a_secret_from_outside_is_not_reported(tmp_path, kind, line):
    assert _scan(tmp_path, kind, line) == []


def test_right_way_is_in_the_language_of_the_file():
    sql, secret = BY_ID["CS-INJ-005"], BY_ID["CS-SEC-007"]
    assert right_way(sql, ".py").startswith("cur.execute(") and right_way(sql, ".java").startswith("conn.prepare")
    assert right_way(sql, ".tsx") == right_way(sql, ".js") and right_way(sql, ".lua") == ""
    assert right_way(secret, ".py") == 'api_key = os.environ["API_KEY"]'
    assert right_way(secret, ".vue") == "const apiKey = process.env.API_KEY" and right_way(secret, ".pem") == ""


def test_html_shows_the_right_way_next_to_the_finding(tmp_path):
    found = _scan(tmp_path, ".js", "box.innerHTML = name")
    assert "for example: <code>box.textContent = name</code>" in as_html(found, "1")
    found[0].file += " (commit abc1234)"                                    # what --history adds
    assert "for example: <code>box.textContent = name</code>" in as_html(found, "1")
    found = _scan(tmp_path, ".js", "<div dangerouslySetInnerHTML={{ __html: text }} />")
    assert "<code>&lt;div&gt;{text}&lt;/div&gt;</code>" in as_html(found, "1")
    found[0].rule_id, found[0].file = "CS-WEB-030", "https://app.example.com/"       # what --site finds
    assert "for example" not in as_html(found, "1")


def test_sarif_help_has_the_pair():
    rules = {r["id"]: r["help"] for r in json.loads(as_sarif([], "1"))["runs"][0]["tool"]["driver"]["rules"]}
    help_ = rules["CS-DES-002"]
    assert help_["text"] == "Use yaml.safe_load."
    assert help_["markdown"] == ("Use yaml.safe_load.\n\nInstead of\n\n```python\nconf = yaml.load(text)\n```\n\n"
                                 "write\n\n```python\nconf = yaml.safe_load(text)\n```")
    assert "markdown" not in rules["CS-SEC-007"]

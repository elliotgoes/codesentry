# test_long_lines.py
# A minified file is one line of up to 1 MB, and a hostile one repeats what a rule looks for. The time
# of every rule has to grow with the line, not with its square: 13 seconds for a 50 KB workflow is a bug.
import re
import time

import pytest

from codesentry.rules_db import RULES
from codesentry.rules_examples import EXAMPLES
from codesentry.scan_engine import scan_file

LENGTH = 60_000
# For the rules without an example, which are the ones about secrets.
SECRETS = ["password", "password=", "password: ", "api_key", "define('pass", "token_", "eyJ-", "<machineKey ", "machine password ",
           "https://a:b", "NEXT_PUBLIC_", "ab ", "_-", "- ", '"', "'", "$", "{"]


def _long_lines(rule):
    """The line that a rule reports, cut after each word and each symbol and repeated: some cut ends
    right before the part of the pattern that looks for the rest. And a line that only starts after a run of blanks."""
    bad = [pair[0] for pair in EXAMPLES.get(rule.id, {}).values()]
    pieces = {line[:m.end()] for line in bad for m in re.finditer(r"\w+|[^\w\s]", line)} | set(SECRETS if rule.secret else ())
    return [(p * (LENGTH // len(p) + 1))[:LENGTH] for p in pieces] + [" " * LENGTH + line for line in [*bad, "x"]]


def _seconds(rule, line):
    start = time.perf_counter()
    for m in rule.pattern.finditer(line):
        if rule.check is not None:
            rule.check(m)
    return time.perf_counter() - start


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_time_grows_with_the_line(rule):
    slow = {line[:30]: seconds for line in _long_lines(rule) if (seconds := _seconds(rule, line)) > 1.5}
    assert slow == {}


def test_a_workflow_with_a_long_line_is_read_at_once(tmp_path):
    path = tmp_path / "ci.yml"
    path.write_text(" " * 50_000 + "uses: github.event.issue.title\n" + " " * 50_000 + "- uses: acme/deploy@main\n", encoding="utf-8")
    start = time.perf_counter()
    assert [(f.rule_id, f.line) for f in scan_file(str(path))] == [("CS-CI-006", 2)]
    assert time.perf_counter() - start < 2

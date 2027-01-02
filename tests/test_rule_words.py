# test_rule_words.py
# A rule only runs on the lines that have one of its words. That must never change a finding.
import glob
import os
import re

import pytest

from codesentry import rule_words, scan_engine
from codesentry.rule_words import fold, index_rules, lines_to_check, required_words
from codesentry.rules_db import RULES


@pytest.mark.parametrize("regex,words", [
    (r"os\.system\s*\(", {"os.system"}),
    (r"\bAKIA[0-9A-Z]{16}\b", {"akia"}),
    (r"(?i)api[_-]?key", {"apikey", "api_key", "api-key"}),
    (r"gh[po]_\w+|github_pat_\w+", {"ghp_", "gho_", "github_pat_"}),
    (r"sbp_\d+|sb_secret_\d+", {"sbp_", "sb_secret_"}),             # the parser takes the common "sb" out
    (r"ab(?:c\d|(?:de\d){2})\w", {"abc", "abde"}),
    (r"ab(?:c\d)?e", {"ab"}),                                       # what may be missing promises nothing
    (r"(?:password|pass)\w*", {"pass"}),                            # "pass" covers "password"
    (r"(?:foo|bar)baz", {"foobaz", "barbaz"}),
    (r"(ab)?cd", {"cd"}),
    (r"(?:abc){2,}", {"abc"}),
    (r"ab(?!c)d", {"abd"}),
    (r"ab*cd", {"cd"}),
    (r"ab|\d+", None),                  # one way in without a word: no promise
    (r"(?:ab|)", None),
    (r"(a)?(?(1)bcd|efg)", None),
    (r"(?i)\u00e7\u00e3o", {"o"}),      # only plain letters count: the others have several lower cases
    (r"\d{4}", None),
])
def test_words_a_match_cannot_do_without(regex, words):
    assert required_words(re.compile(regex)) == (None if words is None else frozenset(words))


def test_fold_agrees_with_ignorecase():
    """Outside a-z, IGNORECASE also takes a dotless i, a long s and the Kelvin sign."""
    everything = "".join(map(chr, [*range(0x80, 0xD800), *range(0xE000, 0x110000)]))
    odd = re.findall(r"(?i)[a-z]", everything)
    assert len(odd) == 4
    for c in odd:
        assert re.fullmatch("(?i)" + fold(c), c)
    assert len(fold(everything)) == len(everything)     # offsets still point at the same line


def _everywhere(ext, not_needed=frozenset()):
    """The same rules, all of them on every line."""
    rules = [r for r in RULES if r.exts is None or ext in r.exts]
    return rule_words.RuleIndex(rules, None, {}, frozenset(range(len(rules))))


@pytest.mark.parametrize("ext", [".py", ".js", ".php", ".java", ".c", ".yml", ".env", ".html"])
def test_same_findings_as_running_every_rule_on_every_line(ext, monkeypatch):
    here = os.path.dirname(__file__)        # the tests are full of lines that must be reported
    lines = []
    for name in sorted(glob.glob(os.path.join(here, "test_*.py"))):
        with open(name, encoding="utf-8") as fh:
            lines += fh.readlines()
    lines += [ln.upper() for ln in lines[:800]] + ["\u017fenha = 'x9f8a7b6c5'\n", "AP\u0131_KEY = 'x9f8a7b6c5'\n"]
    quick = scan_engine._scan_lines(lines, ext, "f")
    monkeypatch.setattr(scan_engine, "_rules_for", _everywhere)
    assert quick == scan_engine._scan_lines(lines, ext, "f")
    assert len(quick) > 50      # the sample is not empty


def test_words_that_start_or_overlap_inside_others():
    class R:
        def __init__(self, regex):
            self.pattern = re.compile(regex)
    rules = [R("api-"), R("api-key"), R("key="), R("ey=a"), R("zz")]
    index = index_rules(rules)
    lines = ["API-key=abc\n", "api-docs\n", "monkey=1\n", "ap\n", "i-key\n", "pizza\n", "key=a"]
    assert [(n, [rules.index(r) for r in rs]) for n, rs in lines_to_check(lines, index)] == [
        (0, [0, 1, 2, 3]), (1, [0]), (2, [2]), (5, [4]), (6, [2, 3])]


def test_no_rule_has_to_run_on_every_line():
    assert [RULES[i].id for i in index_rules(RULES).always] == []


def test_without_the_regex_parser_every_rule_runs_everywhere(monkeypatch):
    monkeypatch.setattr(rule_words, "_parser", None)
    monkeypatch.setattr(rule_words, "required_words", required_words.__wrapped__)   # nothing remembered
    index = index_rules(RULES)
    assert len(index.always) == len(RULES) and not index.words
    assert [n for n, rules in lines_to_check(["a\n", "b\n"], index) if len(rules) == len(RULES)] == [0, 1]


def test_lines_are_told_apart_with_or_without_line_breaks():
    index = index_rules([r for r in RULES if r.id == "CS-SEC-001"])
    for lines in (["x\n", "\n", "AKIA\n", "x AKIA AKIA\n", "x"], ["x", "", "AKIA", "x AKIA AKIA", "x"]):
        assert [n for n, _ in lines_to_check(lines, index)] == [2, 3]
    assert list(lines_to_check([], index)) == []

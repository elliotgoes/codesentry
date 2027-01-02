# rule_words.py
# The words a rule cannot match without, read from its own regex. Looking for a word is far cheaper
# than running a regex, so each rule only runs on the lines that have one of its words: the same
# findings, several times faster.

import os
import re
from bisect import bisect_right
from functools import lru_cache
from itertools import accumulate
from typing import Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Tuple

try:  # the parser behind re.compile. It is not public: without it every rule simply runs everywhere
    from re import _constants as _op, _parser
except ImportError:
    try:
        import sre_constants as _op  # Python 3.10
        import sre_parse as _parser
    except ImportError:
        _op = _parser = None

_MAX_TEXTS = 16  # alternatives followed side by side: api[_-]?key is apikey, api_key and api-key
# re.IGNORECASE also takes these as i, s and k (a dotless i, a long s, the Kelvin sign).
_LOOKALIKES = {"\u0130": "i", "\u0131": "i", "\u017f": "s", "\u212a": "k"}
_TO_ASCII = str.maketrans(_LOOKALIKES)


def fold(text: str) -> str:
    """Lower case, one character for each one of `text`."""
    if not text.isascii() and any(c in text for c in _LOOKALIKES):
        text = text.translate(_TO_ASCII)
    return text.lower()


def _texts(op, arg) -> Optional[set]:
    """Every text that one step of a regex can match, or None when they are not a short list."""
    if op is _op.LITERAL:
        return {chr(arg).lower()} if arg < 128 else None
    if op in (_op.AT, _op.ASSERT, _op.ASSERT_NOT):  # a place in the text, not a part of it
        return {""}
    if op is _op.IN:
        found = [_texts(*step) for step in arg]
    elif op is _op.BRANCH:
        found = [_joined(items) for items in arg[1]]
    elif op is _op.SUBPATTERN:
        return _joined(arg[3])
    elif op in (_op.MAX_REPEAT, _op.MIN_REPEAT) and arg[:2] == (0, 1):
        found = [{""}, _joined(arg[2])]
    else:
        return None
    if any(f is None for f in found) or sum(map(len, found)) > _MAX_TEXTS:
        return None
    return set().union(*found)


def _joined(items) -> Optional[set]:
    run = {""}
    for op, arg in items:
        texts = _texts(op, arg)
        if texts is None or len(run) * len(texts) > _MAX_TEXTS:
            return None
        run = {a + b for a in run for b in texts}
    return run


def _better(a: Optional[set], b: Optional[set]) -> Optional[set]:
    """The most selective promise: its shortest word is the longest; then, the fewest words."""
    options = [set(s) for s in (a, b) if s and all(s)]
    return max(options, key=lambda s: (min(map(len, s)), -len(s)), default=None)


def _needed(items, run: Iterable[str] = ("",)) -> Optional[set]:
    """`run`: the texts that can come right before `items`. The parser takes the common start out
    of "sbp_|sb_secret_", so the words only come back whole if each side gets it."""
    best = None
    for op, arg in items:
        texts = _texts(op, arg)
        if texts is not None:
            if len(run) * len(texts) > _MAX_TEXTS:
                best, run = _better(best, run), {""}
            run = {a + b for a in run for b in texts}
            continue
        inside = None
        if op is _op.SUBPATTERN:
            inside = _needed(arg[3], run)
        elif op is _op.BRANCH:
            each = [_needed(alternative, run) for alternative in arg[1]]
            inside = set().union(*each) if all(each) else None
        elif op in (_op.MAX_REPEAT, _op.MIN_REPEAT) and arg[0] >= 1:
            inside = _needed(arg[2], run)
        best, run = _better(_better(best, run), inside), {""}
    return _better(best, run)


@lru_cache(maxsize=None)
def required_words(pattern: "re.Pattern") -> Optional[FrozenSet[str]]:
    """Words in lower case: every match of `pattern` has at least one of them, in some case.
    None when the regex makes no such promise."""
    if _parser is None:
        return None
    try:
        words = _needed(_parser.parse(pattern.pattern, pattern.flags))
    except Exception:  # a parser that changed: give up the shortcut, never the rule
        return None
    if not words:
        return None
    return frozenset(w for w in words if not any(o != w and o in w for o in words))  # "pass" covers "password"


class RuleIndex(NamedTuple):
    rules: Sequence
    words: Optional["re.Pattern"]           # finds the longest word that starts at a place
    needed_by: Dict[str, Tuple[int, ...]]   # word -> positions of the rules that wait for it
    always: FrozenSet[int]                  # rules with no required word


def _tree(words: Sequence[str]) -> str:
    """One regex for all the words, as a tree: pass, pat, token -> (?:pa(?:ss|t)|token). One pass
    over the text finds them all, and more words hardly make it slower."""
    start = os.path.commonprefix(words)
    sides: Dict[str, list] = {}
    for rest in (w[len(start):] for w in words):
        sides.setdefault(rest[:1], []).append(rest)
    ends_here = sides.pop("", None)
    body = "|".join(_tree(side) for _, side in sorted(sides.items()))
    return re.escape(start) + (f"(?:{body})" + ("?" if ends_here else "") if body else "")


def index_rules(rules: Sequence) -> RuleIndex:
    by_word, always = {}, set()
    for i, rule in enumerate(rules):
        words = required_words(rule.pattern)
        if words is None:
            always.add(i)
        for word in words or ():
            by_word.setdefault(word, set()).add(i)
    # "api-key" also answers for "api-", which starts at the same place and is not looked for again.
    needed_by = {w: tuple(sorted(set().union(*(by_word.get(w[:n], ()) for n in range(1, len(w) + 1)))))
                 for w in by_word}
    return RuleIndex(rules, re.compile(_tree(sorted(by_word))) if by_word else None, needed_by, frozenset(always))


def lines_to_check(lines: List[str], index: RuleIndex) -> Iterator[Tuple[int, list]]:
    """(position of the line, rules that may match in it), in order."""
    hits = {n: set(index.always) for n in range(len(lines))} if index.always else {}
    if index.words:
        text = fold("".join(lines))
        ends = list(accumulate(map(len, lines)))
        found = index.words.search(text)
        while found:
            at = found.start()
            hits.setdefault(bisect_right(ends, at), set()).update(index.needed_by[found.group()])
            found = index.words.search(text, at + 1)
    for n in sorted(hits):
        yield n, [index.rules[i] for i in sorted(hits[n])]

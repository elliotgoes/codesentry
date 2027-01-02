# baseline.py
# Accept the findings a project has today and, from then on, report only the new ones.

import json
import os
import re
from collections import Counter
from typing import Callable, Iterable, List, NamedTuple, Tuple, TypeVar

from .scan_engine import Finding, run_salt

_COMMIT = re.compile(r" \(commit [0-9a-f]+\)$")
_FIELDS = ("rule", "file", "snippet", "secret_hash")
_T = TypeVar("_T")


class BaselineError(Exception):
    pass


class Compared(NamedTuple):
    new: List[Finding]
    accepted: int       # findings that were already in the baseline
    gone: int           # entries of the baseline that no finding matches any more


def _key(f: Finding, folder: str) -> Tuple[str, ...]:
    """What makes two findings the same one in two runs. The line number is not part of it, or any
    change above a finding would make it new."""
    file = f.file
    if os.path.exists(file):        # not a URL, a file of a GitHub link or one of an old commit
        try:
            file = os.path.relpath(os.path.join(os.path.realpath(os.path.dirname(file)), os.path.basename(file)), folder)
        except ValueError:          # another drive on Windows
            pass
    # A secret that was changed in place has the same masked snippet, so a part of its salted hash tells
    # it apart. 16 bits are enough for that, and too few to confirm a guess of the secret.
    return f.rule_id, _COMMIT.sub("", file).replace(os.sep, "/"), f.snippet, f.fingerprint[:4]


def _keyed(path: str, findings: Iterable[Finding]) -> List[Tuple[Finding, Tuple[str, ...]]]:
    """The findings and their keys, without the ones in the baseline itself: its snippets are code too."""
    folder, name = os.path.split(os.path.realpath(path))
    keyed = [(f, _key(f, folder)) for f in findings]
    return [(f, key) for f, key in keyed if key[1] != name]


def not_in(known: Counter, items: Iterable[_T], key: Callable[[_T], tuple]) -> List[_T]:
    """The items that are not in `known`, from which the others are taken out. If something was there
    twice and now shows up three times, the last one is new."""
    new = []
    for item in items:
        if known[key(item)] > 0:
            known[key(item)] -= 1
        else:
            new.append(item)
    return new


def read_baseline(path: str) -> Tuple[bytes, Counter]:
    """(salt of the hashes, accepted findings)"""
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        accepted: Counter = Counter()
        for entry in data["findings"]:
            accepted[tuple(str(entry.get(field, "")) for field in _FIELDS)] += int(entry.get("times", 1))
        return bytes.fromhex(data["salt"]), accepted
    except OSError as exc:
        raise BaselineError(f"could not read {path}: {exc.strerror or exc}") from exc
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        raise BaselineError(f"{path} is not a baseline written by codesentry --write-baseline") from exc


def write_baseline(path: str, findings: List[Finding]) -> None:
    """Paths are relative to the folder of the baseline, so it works in any copy of the project."""
    accepted = Counter(key for _, key in _keyed(path, findings))
    entries = []
    for key in sorted(accepted, key=lambda k: (k[1], k[0], k[2], k[3])):
        entry = {field: value for field, value in zip(_FIELDS, key) if value}
        entries.append({**entry, "times": accepted[key]} if accepted[key] > 1 else entry)
    try:
        # backslashreplace: a file name that is not UTF-8 becomes a JSON escape and reads back the same.
        with open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump({"about": "Findings accepted with codesentry --write-baseline. Secrets are masked.",
                       "salt": run_salt().hex(), "findings": entries}, fh, indent=1, ensure_ascii=False)
            fh.write("\n")
    except OSError as exc:
        raise BaselineError(f"could not write {path}: {exc.strerror or exc}") from exc


def compare(path: str, findings: List[Finding]) -> Compared:
    left = read_baseline(path)[1]
    keyed = _keyed(path, findings)
    new = not_in(left, keyed, lambda pair: pair[1])
    return Compared([f for f, _ in new], len(keyed) - len(new), sum(left.values()))

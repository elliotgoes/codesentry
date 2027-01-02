# scan_engine.py
# Core scanning logic: walks files, applies rules, returns findings.

import codecs
import io
import os
import re
import hmac
import signal
import fnmatch
from bisect import bisect_left
from dataclasses import dataclass, asdict, field, replace
from datetime import date
from functools import lru_cache
from itertools import repeat
from typing import Callable, Iterable, List, NamedTuple, Optional, Tuple

from . import python_reader
from .rule_words import RuleIndex, index_rules, lines_to_check
from .rules_db import (RULES, SEVERITY_ORDER, PLACEHOLDER_HINTS, CODE_EXTS, CONFIG_EXTS, is_placeholder,
                       strict_secret)

# Dependencies, what tools build, and their caches, which quote the code: .pytest_cache holds the name
# of every test, with its parameters, in a file without extension.
DEFAULT_EXCLUDE_DIRS = {".git", ".hg", ".svn", "node_modules", "venv", ".venv", "__pycache__",
                        "dist", "build", ".idea", ".vscode", "target", ".tox", ".nox",
                        ".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis"}
# Only the secret rules apply to these: keys and credentials, databases and state, documents,
# templates, and languages without rules of their own. "" is a file without extension.
SECRET_EXTS = frozenset("""
    .pem .key .p8 .ppk .cnf .tfvars .netrc .dockerfile .ovpn .pubxml .publishsettings .plist
    .sql .tfstate .har .ipynb .rst
    .example .sample .dist .template .tmpl .tpl .j2 .hcl .nomad
    .gradle .groovy .scala .swift .dart .ex .exs .hs .pl .pm .ps1 .psm1 .bat .cmd .r .jl .clj .m .mm .vb
""".split()) | {""}
SCAN_EXTS = CODE_EXTS | CONFIG_EXTS | SECRET_EXTS | {".html", ".md", ".txt"}
# The same language under another extension.
_SAME_AS = {".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts", ".pyw": ".py", ".phtml": ".php",
            ".bash": ".sh", ".zsh": ".sh", ".ksh": ".sh", ".bats": ".sh",
            ".astro": ".svelte", ".htm": ".html", ".markdown": ".md", ".mdx": ".md"}
# A copy of another file: config.yml.example and wp-config.php.bak go by what comes before.
_COPIES = frozenset({".example", ".sample", ".dist", ".template", ".tmpl", ".tpl", ".j2",
                     ".bak", ".old", ".orig", ".save"})
# Files without a useful extension, and the one the rules should see instead.
_KIND_BY_NAME = {
    ".npmrc": ".cnf", ".pypirc": ".cnf", "credentials": ".cnf",  # ~/.aws/credentials
    ".netrc": ".netrc", "_netrc": ".netrc", ".git-credentials": ".txt",
    "id_rsa": ".key", "id_dsa": ".key", "id_ecdsa": ".key", "id_ed25519": ".key",
}
_DOCKERFILE = re.compile(r"(?:docker|container)file(?:[.-].+)?")
MAX_FILE_BYTES = 1_000_000
IGNORE_MARKERS = ("nosec", "codesentry:ignore")
# Generic rules where placeholder values (changeme, your_key...) are not real secrets.
# The test itself is each rule's `check` (see rules_db).
PLACEHOLDER_RULES = {"CS-SEC-007", "CS-SEC-008", "CS-SEC-023", "CS-SEC-024", "CS-SEC-025"}
# Of those, the ones that only go by a name such as "password" next to the value.
_BY_NAME_RULES = {"CS-SEC-007", "CS-SEC-023", "CS-SEC-024"}

# An ignore marker counts only after a comment opener and as a whole word, so
# "nosecurity" or a string like "nosecure-..." do not silence the line.
# "codesentry:ignore[CS-SEC-007, CS-CFG-002] until=2027-06-01 reason" silences only the
# listed rules, and only up to that day. Alone in a comment, it counts for the line below.
# Two searches, not one regex: a single "opener.*?marker" pattern restarts at
# every "#" and is quadratic on a long line.
_COMMENT = re.compile(r"#|//|/\*|<!--|--")
_MARKER = re.compile(r"(?<![\w:-])(?:nosec|codesentry:ignore)(?![\w-])(?:\[(?P<ids>[^\]]*)\])?(?P<rest>[^\n]*)")
_UNTIL = re.compile(r"(?<![\w-])until(?:\s*=\s*|\s*:?\s*(?=\d{4}-))([^\s,;)]*)")
_MARK_ABOVE = re.compile(r"\s*(?:#|//|/\*|<!--|--)\s*codesentry:ignore(?![\w-])")
_MARKS_ABOVE = 5  # lines; a limit, so a file full of them is still read in linear time


@dataclass
class Finding:
    rule_id: str
    name: str
    severity: str
    cwe: str
    file: str
    line: int
    snippet: str
    fix: str
    column: int = 1
    # Secret rules only: a hash of the secret, equal only for equal secrets (see _fingerprint). The
    # masked snippets all look the same ('api_key = "****"'). Never part of a report: to_dict drops it.
    fingerprint: str = field(default="", repr=False, compare=False)
    confidence: str = "HIGH"  # how sure it is that it matters; `severity` is how bad it would be

    def to_dict(self):
        data = asdict(self)
        del data["fingerprint"]
        return data


def by_importance(f: Finding) -> tuple:
    """Sort key: the most severe first, and in each severity the most certain."""
    return -SEVERITY_ORDER[f.severity], -SEVERITY_ORDER[f.confidence], f.file, f.line, f.column


class SkippedFile(NamedTuple):
    file: str
    reason: str


def mask(value: str, reveal: int = 0) -> str:
    """Hide a secret entirely; `reveal` keeps a fixed public prefix such as "AKIA"."""
    v = value.strip()
    return (v[:reveal] if 0 < reveal < len(v) else "") + "****"


def _is_placeholder(text: str) -> bool:
    return is_placeholder(text)


class Ignored(NamedTuple):
    """A finding that a comment in the code silences."""
    finding: Finding
    until: str      # "" = no end
    reason: str


class _Mark(NamedTuple):
    rules: frozenset  # empty: every rule
    until: str
    reason: str

    def valid(self) -> bool:
        """Up to the last day, included. A date that cannot be read is not valid: a typo must not
        silence a finding for good."""
        if not self.until:
            return True
        try:
            return len(self.until) == 10 and date.fromisoformat(self.until) >= _today()
        except ValueError:
            return False


def _today() -> date:
    return date.today()


def _mark(line: str) -> Optional[_Mark]:
    """The ignore comment of a line, if there is one."""
    if not any(marker in line for marker in IGNORE_MARKERS):
        return None
    opener = _COMMENT.search(line)
    m = _MARKER.search(line, opener.end()) if opener else None
    if not m:
        return None
    rest = re.sub(r"(?:\*/|-->).*", "", m.group("rest"))
    until = _UNTIL.search(rest)
    return _Mark(frozenset(i.upper() for i in re.split(r"[\s,]+", m.group("ids") or "") if i),
                 (until.group(1).rstrip(".") or "?") if until else "",
                 " ".join(_UNTIL.sub("", rest).split()).strip(" :-"))


def _marks(lines: List[str], at: int) -> List[_Mark]:
    """The ignore comments that count for a line: its own, and the ones right above it that are alone in
    their line and start by `codesentry:ignore`. Text that only mentions the marker does not count there."""
    marks = [_mark(lines[at])]
    for line in lines[max(at - _MARKS_ABOVE, 0):at][::-1]:
        if not _MARK_ABOVE.match(line) or re.search(r"(?:\*/|-->)\s*\S", line):
            break
        marks.append(_mark(line))
    return [m for m in marks if m]


def _glob_regex(glob: str) -> "re.Pattern":
    """A glob over "/"-separated paths: "*" and "?" stay in one folder, "**" crosses folders."""
    g = glob.replace(os.sep, "/").lstrip("/")
    while g.startswith("./"):
        g = g[2:]
    out, i = [], 0
    while i < len(g):
        if g.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif g.startswith("**", i):
            out.append(".*")
            i += 2
        elif g[i] == "*":
            out.append("[^/]*")
            i += 1
        elif g[i] == "?":
            out.append("[^/]")
            i += 1
        elif g[i] == "[" and g.find("]", i + 2) != -1:
            j = g.find("]", i + 2)
            body = g[i + 1:j]
            out.append("[" + ("^" + body[1:] if body.startswith("!") else body).replace("\\", "\\\\") + "]")
            i = j + 1
        else:
            out.append(re.escape(g[i]))
            i += 1
    return re.compile("".join(out), re.IGNORECASE if os.path.normcase("A") == "a" else 0)


def _excluder(root: str, exclude_globs: Iterable[str]) -> Callable[[str], bool]:
    """Exclude a path when a glob matches it relative to `root` ("tests/*",
    "**/fixtures/**"), its file or folder name ("*.min.js", "tests") or, as
    before, the path as given."""
    globs = [g for g in exclude_globs if g]
    relative = [_glob_regex(g) for g in globs]

    def excluded(p: str) -> bool:
        if not globs:
            return False
        rel = os.path.relpath(p, root).replace(os.sep, "/")
        name = os.path.basename(p)
        return (any(r.fullmatch(rel) for r in relative)
                or any(fnmatch.fnmatch(name, g) or fnmatch.fnmatch(p, g) for g in globs))

    return excluded


IGNORE_FILE = ".codesentryignore"


def read_ignore_file(folder: str) -> List[str]:
    """Globs from `<folder>/.codesentryignore`: one per line, blank lines and '#' comments skipped."""
    try:
        with open(os.path.join(folder, IGNORE_FILE), "r", encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh]
    except OSError:
        return []
    return [ln for ln in lines if ln and not ln.startswith("#")]


def file_kind(path: str) -> str:
    """The extension the rules go by. Usually the file's own; .env files, Dockerfiles
    and credential files (.npmrc, id_rsa...) are known by their name."""
    name = os.path.basename(path).lower()
    if name.startswith(".env"):
        return ".env"
    stem, ext = os.path.splitext(name)
    if ext in _COPIES and file_kind(stem) in SCAN_EXTS - {""}:
        return file_kind(stem)
    ext = _SAME_AS.get(ext, ext)
    if ext not in CODE_EXTS | CONFIG_EXTS | {".md", ".html", ".txt"} and _DOCKERFILE.fullmatch(name):
        return ".dockerfile"  # not dockerfile_utils.py
    return _KIND_BY_NAME.get(name, ext)


def iter_files(path: str, exclude_globs: Iterable[str] = (), use_ignore_file: bool = True,
               wanted: Callable[[str], bool] = lambda name: file_kind(name) in SCAN_EXTS) -> Iterable[str]:
    """`wanted`: whether a file of a folder matters, by its name. By default, when there are rules for it."""
    if use_ignore_file and os.path.isdir(path):
        exclude_globs = list(exclude_globs) + read_ignore_file(path)
    if os.path.isfile(path):
        if not _excluder(os.path.dirname(path) or ".", exclude_globs)(path):
            yield path
        return
    excluded = _excluder(path, exclude_globs)
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in DEFAULT_EXCLUDE_DIRS
                   and not excluded(os.path.join(root, d))]
        for name in files:
            full = os.path.join(root, name)
            if wanted(name) and not excluded(full):
                yield full


def _secret_span(match) -> Tuple[int, int]:
    """Where the secret is in the line. The private key rules match only the BEGIN header, and the
    key comes after it: up to the next header, or to the end of the line."""
    if match.groupdict().get("secret") is not None:
        return match.span("secret")
    end = match.string.find("-----", match.end())
    return match.start(), end if end >= 0 else len(match.string)


def _secrets_in(found) -> List[Tuple[int, int, int]]:
    """(start, end, characters to reveal) of every secret of one line, in order. Secrets that overlap
    become one, and it only keeps a public prefix if all of them start and end together. A rule that
    is not about the value itself can still have a `secret` group: what its line must not show."""
    spans: List[Tuple[int, int, int]] = []
    for a, b, reveal in sorted((*_secret_span(m), rule.reveal) for rule, m in found
                               if rule.secret or m.groupdict().get("secret")):
        if spans and a < spans[-1][1]:
            x, y, r = spans[-1]
            spans[-1] = (x, max(y, b), max(r, reveal) if (x, y) == (a, b) else 0)
        else:
            spans.append((a, b, reveal))
    return spans


def _touching(spans: List[tuple], start: int, end: int) -> range:
    """Positions of the spans that overlap start..end. They are in order and apart from each other."""
    first = bisect_left(spans, (start,))
    if first and spans[first - 1][1] > start:
        first -= 1
    return range(first, bisect_left(spans, (end,)))


def _one_per_secret(found) -> List[tuple]:
    """(rule, match, severity): of the rules that see the same secret, only the most specific one. A
    known format (ghp_...) comes before a known place (a URL), and that one before a name ("token" = ...).
    It takes the highest severity among them, so a secret never drops below --fail-on."""
    def generic(i):
        rule, match = found[i]
        return (rule.id in PLACEHOLDER_RULES) + (rule.id in _BY_NAME_RULES), match.start()

    severity = [rule.severity for rule, _ in found]
    taken: List[Tuple[int, int, int]] = []      # (start, end, position in `found`)
    repeated = set()
    for i in sorted((i for i, (rule, _) in enumerate(found) if rule.secret), key=generic):
        a, b = _secret_span(found[i][1])
        same = _touching(taken, a, b)
        if not same:
            taken.insert(same.start, (a, b, i))
            continue
        repeated.add(i)
        for _, _, kept in taken[same.start:same.stop]:
            severity[kept] = max(severity[kept], severity[i], key=SEVERITY_ORDER.get)
    return [(rule, match, severity[i]) for i, (rule, match) in enumerate(found) if i not in repeated]


def _hide(line: str, start: int, end: int, secrets: List[Tuple[int, int, int]]) -> str:
    """line[start:end] with every secret masked: `password = "****"`, `AKIA****`."""
    out, at = [], start
    for a, b, reveal in (secrets[i] for i in _touching(secrets, start, end)):
        out += [line[at:a], mask(line[a:b], reveal)]
        at = b
    return "".join(out) + line[at:end]


# Random, so outside this run a fingerprint says nothing about its secret. It only leaves the process in
# a baseline (--write-baseline), which keeps a small part of each fingerprint and needs the same salt later.
_RUN_SALT = os.urandom(32)


def run_salt() -> bytes:
    return _RUN_SALT


def use_salt(salt: bytes) -> None:
    """To be called before the scan: fingerprints of two salts do not compare."""
    global _RUN_SALT
    _RUN_SALT = salt


def _private_key(lines: List[str], num: int, start: int) -> str:
    """The key after a BEGIN header, which ends at offset `start` of line `num`: on the same line
    (JSON, .env) or on the next ones. "" if its END is missing."""
    body = []
    for i in range(num - 1, len(lines)):
        stop = lines[i].find("-----", start)
        if stop >= 0:
            body.append(lines[i][start:stop])
            return "".join(body) if lines[i].startswith("-----END", stop) else ""
        body.append(lines[i][start:])
        start = 0
    return ""


def _fingerprint(match, lines: List[str], num: int) -> str:
    """A hash to tell secrets apart without keeping them. The private key rules match only the
    BEGIN header, the same in every key, so there it is the key itself that counts, without
    spaces, line breaks or quotes. "" when that key is not whole in `lines`."""
    secret = match.groupdict().get("secret")
    if secret is None:
        secret = re.sub(r"\\[nr]|\W", "", _private_key(lines, num, match.end()))
    if not secret:
        return ""
    # In a file that is not UTF-8, scan_file drops the odd bytes and the history has U+FFFD instead.
    return hmac.digest(_RUN_SALT, secret.replace("\ufffd", "").encode("utf-8"), "sha256").hex()


# Rules that still look inside commented lines (a secret in a comment is still leaked).
_KEEP_IN_COMMENTS = ("CS-SEC",)
_COMMENT_START = ("//", "#", "/*", "* ", "*/", "<!--")
# "--" opens a comment only in SQL and Lua. In a shell script or a config file a line starting with
# "--" is usually a continued command or a flag ("  --anonymous-auth=true \").
_DASH_COMMENT_EXTS = frozenset({".sql", ".lua"})


def _is_comment_line(line: str, ext: str = "") -> bool:
    s = line.lstrip()
    return s.startswith(_COMMENT_START) or (ext in _DASH_COMMENT_EXTS and s.startswith("--"))


# Words of a path that say its code does not run in production. A file such as FooTest.java or
# TestFoo.java has it in camelCase.
_TEST_WORDS = frozenset("""
    test tests testing testdata testutil testutils conftest spec specs e2e fixture fixtures mock mocks cassettes
    example examples sample samples demo demos doc docs documentation tutorial tutorials md rst markdown mdx
""".split())
_TEST_CLASS = re.compile(r"Test[A-Z]\w*\.\w+|\w*[a-z0-9](?:Tests?|TestCase|Spec|Specs|IT)\.\w+")


def is_test_or_example(path: str) -> bool:
    """Tests, examples and documentation. `path` must start at the scanned folder."""
    name = re.split(r"[\\/]", path)[-1]
    return (not _TEST_WORDS.isdisjoint(re.split(r"[\\/_.\s-]+", path.lower()))
            or _TEST_CLASS.fullmatch(name) is not None)


# Files that hold the texts of an interface in each language: locales/es/login.json, lang/de.php, pt-BR.json,
# messages_de.properties. Measured on 1,049 packages: not "login.cy.js", which is a Cypress test, and not a
# "messages" folder, which is usually code.
_LANGUAGE = ("(?:ar|az|be|bg|bn|bs|ca|cs|cy|da|de|el|en|eo|es|et|eu|fa|fi|fil|fr|ga|gl|gu|he|hi|hr|hu|hy|id|is|it|iw|ja|ka|kk"
             "|km|kn|ko|ky|lt|lv|mk|ml|mn|mr|ms|my|nb|ne|nl|nn|no|pa|pl|pt|ro|ru|si|sk|sl|sq|sr|sv|sw|ta|te|th|tl|tr|uk|ur"
             "|uz|vi|zh)(?:[-_@][a-z0-9]{2,8}){0,2}")
_TRANSLATION = re.compile(
    r"(?i)(?:^|[\\/])(?:(?:[^\\/]*[-_.])?(?:locales?|i18n|l10n|translations?|locali[sz]ations?)(?:[-_.][^\\/]*)?(?:$|[\\/])"
    r"|(?:lang|langs|languages?|nls|phrases)[\\/].*\.(?:json|ya?ml|php|[jt]s|properties|ini|xml|resx|toml)$"
    r"|" + _LANGUAGE + r"\.(?:json|ya?ml|php)$|(?:[^\\/]*_" + _LANGUAGE + r"|messages|language)\.properties$)")


def is_translation(path: str) -> bool:
    """There "password" is followed by its translation, so only a value that no text looks like is a secret."""
    return _TRANSLATION.search(path) is not None


def _confidence(rule, match, example: bool) -> str:
    """The rule's own, one level down for a weak value and one more in a test, example or document."""
    level = SEVERITY_ORDER[rule.confidence] - (rule.sure is not None and not rule.sure(match)) - example
    return next(name for name, n in SEVERITY_ORDER.items() if n == max(level, 1))


@lru_cache(maxsize=None)
def _rules_for(ext: str, not_needed: frozenset = frozenset()) -> RuleIndex:
    return index_rules([r for r in RULES if (r.exts is None or ext in r.exts) and r.id not in not_needed])


@lru_cache(maxsize=None)
def _rule_as(rule_id: str, confidence: str):
    """The rule, as sure as the reader of the whole file is. "" is the rule's own confidence."""
    rule = next(r for r in RULES if r.id == rule_id)
    return replace(rule, confidence=confidence or rule.confidence, sure=None)


_HERE = re.compile("")


def _scan_lines(lines: List[str], ext: str, path: str, place: str = "", ignored: Optional[List[Ignored]] = None,
                reading: Optional[python_reader.Reading] = None) -> List[Finding]:
    """`place`: the path inside the scanned folder, which says whether this is a test or an example.
    What an ignore comment silences goes to `ignored`, if given.
    `reading`: what was found by reading the file as a whole, for the languages that have a reader."""
    findings: List[Finding] = []
    example = is_test_or_example(place)
    texts = is_translation(place or path)
    to_check = lines_to_check(lines, _rules_for(ext, python_reader.RULES if reading else frozenset()))
    if reading:
        to_check = sorted({**{num - 1: [] for num in reading.hits}, **dict(to_check)}.items())
    for at, rules in to_check:
        num, line = at + 1, lines[at]
        commented = _is_comment_line(line, ext) or reading is not None and num in reading.prose
        found = [(rule, match) for rule in rules
                 if not commented or rule.id.startswith(_KEEP_IN_COMMENTS)
                 for match in rule.pattern.finditer(line)
                 if (rule.check is None or rule.check(match))
                 and not (texts and rule.id in _BY_NAME_RULES and not strict_secret(match))]
        if reading and num in reading.hits:
            told = {rule_id for rule_id, _, _ in reading.hits[num]}
            found = [(rule, match) for rule, match in found if rule.id not in told]
            found += [(_rule_as(rule_id, confidence), _HERE.match(line, column))
                      for rule_id, column, confidence in reading.hits[num]]
        if not found:
            continue
        marks = _marks(lines, at)
        # A finding shows its line, so it hides all the secrets there, also the silenced ones.
        secrets = _secrets_in(found)
        whole = _hide(line, 0, len(line), secrets).strip()[:120]
        for rule, match, severity in _one_per_secret(found):
            snippet = _hide(line, *match.span(), secrets)[:120] if rule.secret else whole
            finding = Finding(rule.id, rule.name, severity, rule.cwe,
                              path, num, snippet, rule.fix, match.start() + 1,
                              _fingerprint(match, lines, num) if rule.secret else "",
                              _confidence(rule, match, example))
            own = [m for m in marks if not m.rules or rule.id in m.rules]
            mark = next((m for m in own if m.valid()), None)
            if mark:
                if ignored is not None:
                    ignored.append(Ignored(finding, mark.until, mark.reason))
                continue
            if own:
                finding.fix += (f" Its ignore comment no longer counts: until={own[0].until} is over, "
                                "or is not a date such as 2027-06-01.")
            findings.append(finding)
    return findings


def scan_file(path: str, max_file_bytes: Optional[int] = MAX_FILE_BYTES,
              skipped: Optional[List[SkippedFile]] = None, place: str = "",
              ignored: Optional[List[Ignored]] = None, data: Optional[bytes] = None) -> List[Finding]:
    """Scan one file. Files over `max_file_bytes` (0 or None: no limit) and
    unreadable files are not scanned, and are appended to `skipped` if given.
    A file without extension is scanned only if it is text: programs have none either.
    `data`: what the file holds, when it is not the version on disk."""
    try:
        with open(path, "rb") if data is None else io.BufferedReader(io.BytesIO(data)) as fh:
            head = fh.peek()
            utf16 = head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))  # SQL Server and PowerShell
            if b"\0" in head and not utf16 and file_kind(path) == "":
                return []
            size = os.path.getsize(path) if data is None else len(data)
            if max_file_bytes and size > max_file_bytes:
                if skipped is not None:
                    skipped.append(SkippedFile(path, f"larger than {max_file_bytes} bytes ({size} bytes)"))
                return []
            lines = io.TextIOWrapper(fh, encoding="utf-16" if utf16 else "utf-8", errors="ignore").readlines()
    except OSError as exc:
        if skipped is not None:
            skipped.append(SkippedFile(path, f"could not be read ({exc.strerror or exc})"))
        return []

    kind = file_kind(path)
    reading = python_reader.read_python("".join(lines)) if kind == ".py" else None
    return _scan_lines(lines, kind, path, place, ignored, reading)


def place_of(file: str, scanned: str) -> str:
    """The part of a path that says whether it is a test or an example. A relative path counts as it was
    typed: `codesentry tests/` scans tests. An absolute one only from the scanned folder on: the folders
    above it say nothing about the code."""
    if not os.path.isabs(scanned):
        return file
    return os.path.relpath(file, scanned if os.path.isdir(scanned) else os.path.dirname(scanned))


# ------------------------------------------------------------ several processes
# One process reads about 8 MB per second, and starting the others takes up to half a second on Windows.
_WORTH_SPLITTING = 8_000_000        # bytes of code
_GROUP = 1_000_000                  # bytes of each task, so that no process runs out of work before the end
_MAX_JOBS = 8                       # a container can show many more CPUs than it lets you use


def _cpus() -> int:
    try:
        return min(len(os.sched_getaffinity(0)), _MAX_JOBS)
    except AttributeError:          # macOS and Windows
        return min(os.cpu_count() or 1, _MAX_JOBS)


def _start_worker(salt: bytes) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)        # Ctrl+C also reaches it: the main process answers
    use_salt(salt)


def _scan_group(files: List[Tuple[str, str]], max_file_bytes: Optional[int]) -> tuple:
    """(findings, skipped files, ignored findings) of a list of (file, its place)."""
    found: List[Finding] = []
    skipped: List[SkippedFile] = []
    ignored: List[Ignored] = []
    for path, place in files:
        found += scan_file(path, max_file_bytes, skipped, place, ignored)
    return found, skipped, ignored


def _groups(files: List[Tuple[str, str]], max_file_bytes: Optional[int]) -> List[List[Tuple[str, str]]]:
    """The files in groups of about _GROUP bytes, or in only one if there is little to read."""
    groups: List[List[Tuple[str, str]]] = [[]]
    total = size = 0
    for file in files:
        try:
            this = os.path.getsize(file[0])
        except OSError:
            this = 0
        if max_file_bytes and this > max_file_bytes:        # it will be skipped
            this = 0
        if size and size + this > _GROUP:
            groups.append([])
            size = 0
        groups[-1].append(file)
        size += this
        total += this
    return groups if total >= _WORTH_SPLITTING else [files]


def _scan_all(files: List[Tuple[str, str]], max_file_bytes: Optional[int], jobs: int) -> List[tuple]:
    groups = _groups(files, max_file_bytes) if jobs > 1 else [files]
    if len(groups) > 1:
        from concurrent.futures import BrokenExecutor       # not at the top: most scans are small
        try:
            from concurrent.futures import ProcessPoolExecutor
            with ProcessPoolExecutor(min(jobs, len(groups)), initializer=_start_worker, initargs=(_RUN_SALT,)) as pool:
                return list(pool.map(_scan_group, groups, repeat(max_file_bytes)))
        except (BrokenExecutor, ImportError, NotImplementedError, OSError):
            pass    # the system allows no more processes, or stopped one of them: do it all in this one
    return [_scan_group(files, max_file_bytes)]


def scan(paths: Iterable[str], exclude_globs: Iterable[str] = (),
         min_severity: str = "LOW", max_file_bytes: Optional[int] = MAX_FILE_BYTES,
         skipped: Optional[List[SkippedFile]] = None,
         use_ignore_file: bool = True, ignored: Optional[List[Ignored]] = None,
         jobs: Optional[int] = 1) -> List[Finding]:
    """Files that were not scanned go to `skipped`, and findings that a comment silences to `ignored`.
    `jobs`: processes for a big scan, None for one per CPU. With more than one, a script of yours that
    calls this needs its `if __name__ == "__main__":`, as with any use of multiprocessing."""
    threshold = SEVERITY_ORDER[min_severity]
    exclude_globs = list(exclude_globs)
    files = [(f, place_of(f, p)) for p in paths for f in iter_files(p, exclude_globs, use_ignore_file)]
    results: List[Finding] = []
    for found, not_scanned, silenced in _scan_all(files, max_file_bytes, _cpus() if jobs is None else jobs):
        results += [f for f in found if SEVERITY_ORDER[f.severity] >= threshold]
        if skipped is not None:
            skipped += not_scanned
        if ignored is not None:
            ignored += [i for i in silenced if SEVERITY_ORDER[i.finding.severity] >= threshold]
    results.sort(key=by_importance)
    return results

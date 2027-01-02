# python_reader.py
# Python is read by its structure, with the `ast` module, and not line by line. So a rule knows what a
# name stands for (`from os import system as run`), what a variable holds at that point, and where a call
# ends. The code is only read, never run. What this version of Python cannot read (code for another one,
# a template) stays with the rules that look at one line at a time.

import ast
import re
import sys
import warnings
from contextlib import contextmanager
from functools import lru_cache
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

# A value is a text: the fixed parts as they are, and one of these marks where a part is not known.
FIXED = "\x01"    # harmless: a number, a constant, something already quoted
RANDOM = "\x02"   # made by `random`, so it can be guessed
UNKNOWN = "\x03"  # a parameter, or what a function gave back
OUTSIDE = "\x04"  # from a request: whoever makes it chooses
ITEM = "\x05"     # before each item of a list
QUOTED = "\x06"   # its quotes were dealt with: harmless between quotes, and not in a command
_MARKS = FIXED + RANDOM + UNKNOWN + OUTSIDE + ITEM + QUOTED
_ONE_MARK = {FIXED, RANDOM, UNKNOWN, OUTSIDE, QUOTED}
_NO_MARKS = str.maketrans(_MARKS, " " * len(_MARKS))

# The line rules that are not needed in a file read here.
RULES = frozenset({"CS-INJ-001", "CS-INJ-002", "CS-INJ-003", "CS-INJ-005", "CS-INJ-007", "CS-INJ-013", "CS-INJ-014",
                   "CS-DES-001", "CS-DES-002", "CS-DES-010", "CS-CRY-001", "CS-CRY-003", "CS-XSS-006", "CS-PTH-001",
                   "CS-SSR-001", "CS-RED-002"})

# A file, or a function, without any of these words has nothing to find here, so it is not read.
_SINKS = re.compile(
    r"\b(?:(?:eval|exec)\s*\(|system|popen|get(?:status)?output|create_subprocess_shell|shell|_?c?[pP]ickle|yaml|marshal|shelve"
    r"|dill|cloudpickle|jsonpickle|hashlib|MD[245]|SHA1?|random|render_template_string|set_(?:signed_)?cookie|xpath"
    r"|XPath|select(?:Nodes|SingleNode)|elementpath"
    r"|SELECT|select\s|(?:INSERT|insert)\s+(?:INTO|into)|(?:DELETE|delete)\s+(?:FROM|from)|(?:UPDATE|update)\s+\S+\s+(?:SET|set)"
    r"|(?:DROP|ALTER|CREATE|TRUNCATE)\s+TABLE|drop\s+table)|\((?i:uid|cn|mail|sAMAccountName|userPrincipalName)\s*=|[\"'/](?:\w?\w?sh|cmd|powershell)(?:\.exe)?[\"']")
_FROM_OUTSIDE = re.compile(r"\b(?:request|get_(?:query_|body_)?arguments?|FieldStorage|route|fastapi|event)\b")
_SINKS_OF_REQUESTS = re.compile(
    r"open|remove|unlink|listdir|scandir|rmtree|copy|move|send_f|send_from|(?:read|write)_(?:text|bytes)|save|requests|httpx|url"
    r"|redirect|Redirect|make_response|Response|Markup|mark_safe|Template|from_string|route")

_LONGEST = 4_000        # characters kept of a value
_DEEPEST = 12           # parts of a name: a.b.c
_BUDGET = 20_000_000    # characters of values to look at in one file; no real file gets near it
_PARTS = 200_000        # parts of a file: each one takes 1 to 2 KB of memory. The biggest real ones have 50,000
_CHAIN = 20_000         # see read_python

# What runs, or turns into objects, whatever it gets, and how little is enough to report it: 0 = anything,
# 2 = a part that is not fixed.
_RUNS = {
    **dict.fromkeys((b + f for b in ("", "builtins.", "__builtin__.") for f in ("eval", "exec")), ("CS-INJ-001", 0)),
    "*.render_template_string": ("CS-INJ-007", 2),
    **dict.fromkeys(("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput", "commands.getoutput",
                     "commands.getstatusoutput", "asyncio.create_subprocess_shell"), ("CS-INJ-002", 2)),
    **dict.fromkeys((f"{m}.{f}" for m in ("pickle", "cPickle", "_pickle") for f in ("load", "loads", "Unpickler")),
                    ("CS-DES-001", 0)),
    **dict.fromkeys(("yaml.load", "yaml.load_all"), ("CS-DES-002", 0)),
    **dict.fromkeys((f"{m}.{f}" for m in ("marshal", "dill", "cloudpickle", "jsonpickle") for f in ("load", "loads", "decode")),
                    ("CS-DES-010", 0)),
    **dict.fromkeys(("yaml.unsafe_load", "yaml.unsafe_load_all", "yaml.full_load", "yaml.full_load_all", "shelve.open"),
                    ("CS-DES-010", 0)),
}
# What only matters with data from a request.
_WITH_REQUEST = {
    **dict.fromkeys(("open", "io.open", "codecs.open", "os.open", "aiofiles.open", "os.remove", "os.unlink", "os.listdir",
                     "os.scandir", "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move", "*.send_file",
                     "*.FileResponse", "*.send_from_directory"), "CS-PTH-001"),
    **dict.fromkeys((f"{m}.{f}" for m in ("requests", "httpx") for f in ("get", "post", "put", "delete", "head", "patch")),
                    "CS-SSR-001"),
    **dict.fromkeys(("urllib.request.urlopen", "urllib2.urlopen", "urllib.urlopen", "urllib.request.urlretrieve"), "CS-SSR-001"),
    **dict.fromkeys(("*.redirect", "*.HttpResponseRedirect", "*.RedirectResponse"), "CS-RED-002"),
    **dict.fromkeys(("*.make_response", "*.HttpResponse", "*.HTMLResponse", "flask.Response", "*.Markup", "*.mark_safe"),
                    "CS-XSS-006"),
    "jinja2.Template": "CS-INJ-007", "mako.template.Template": "CS-INJ-007", "*.from_string": "CS-INJ-007",
}
_FILE_METHODS = {"open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink"}  # of a pathlib.Path
_XPATH = {"xpath": 0, "XPath": 0, "selectNodes": 0, "selectSingleNode": 0, "evaluate": 0, "elementpath.select": 1}
_COMMANDS = {"run", "call", "Popen", "check_call", "check_output"}
_COOKIES = {"set_cookie", "set_signed_cookie"}
# The last part of the name of all the calls that matter. The others are done at once.
_LOOKED_AT = ({name.rpartition(".")[2] for name in (*_RUNS, *_WITH_REQUEST, *_XPATH)} | _FILE_METHODS | _COMMANDS | _COOKIES
              | {"save", "new", "md5", "sha1", "MD5", "SHA1"})
# Names that the first argument goes by.
_FIRST = ("url", "location", "to", "file", "path", "filename", "path_or_file", "filename_or_fp", "args", "cmd", "command",
          "source", "stream", "content", "response", "string", "data", "expression")

_WEAK_HASH = re.compile(r"hashlib\.(?:md5|sha1)|Crypto(?:dome)?\.Hash\.(?:MD[245]|SHA1?)\.new|cryptography\.[\w.]*hashes\.(?:MD5|SHA1)")
_WEAK_HASH_NAME = re.compile(r"(?i)md[245]|sha-?1?")
_QUOTES = re.compile("['\"<]+")
_OF_A_URL = {"netloc", "hostname", "host", "scheme"}
# The request chooses the server, and not only what comes after it.
_CHOOSES_HOST = re.compile(r"[\s\x05]*(?:\w+://)?[^/?#\x01\x03]*\x04")
_IN_QUERY = re.compile(r"[\['\"=(][^\x03\x04]*[\x03\x04]")
_SHELL_C = re.compile(r"\x05(?:/\S*/)?(?:\w?\w?sh|(?:cmd|powershell)(?:\.exe)?)\x05(?:-\w*c|/[cC]|-Command)\x05[^\x05]*[\x03\x04]")

# SQL in capitals anywhere, or in small letters at the start: "please select a file from {folder}" is a sentence.
_SQL = re.compile(r"\b(?:(SELECT)|(?:INSERT|REPLACE)\s+INTO|DELETE\s+FROM|UPDATE\s+\S{1,80}\s+SET|((?:DROP|ALTER|CREATE|TRUNCATE)\s+TABLE))\b"
                  r"|(?m:^|(?<=[(;\"'`\x01-\x06]))[ \t]*(?:(select)|insert\s+into|delete\s+from|update\s+\S{1,80}\s+set|(drop\s+table))\b")
_FROM = re.compile(r"\b(?:FROM|from)\b")
_HOLE = re.compile(r"[\x03\x04]|(?<!['\"])\x06")
# What comes before the name of a table or a column, which cannot be a parameter of the query.
_NAME_COMES = re.compile(r"(?i)\b(?:from|into|update|table|join|by|as|set|index|view|database|schema|column|limit|offset|exists|select|\.)"
                         r"[\s`\"\[(]*(?:[\w\x01-\x03\x06]+[`\"\]]?\s*[.,]\s*[`\"\[]?)*$")
_LDAP = re.compile(r"(?i)\(\s*(?:uid|cn|sAMAccountName|userPrincipalName|mail)\s*=\s*\*?([\x03\x04])")
# Words for people to read, not for a database.
_MESSAGE = re.compile(r"print|debug|info|warn(?:ing)?|error|critical|exception|log|echo|fail|exit|abort|add_argument|\w*(?:Error|Exception|Warning)")

_REQUEST = re.compile(r"(?:.*[.$])?request\.(?:args|form|values|cookies|headers|files|json|data|stream|view_args|query_string"
                      r"|GET|POST|FILES|COOKIES|META|body|query_params|path_params|query|params|forms|match_info|rel_url|arguments"
                      r"|get_json|get_data)\b|\$self\.get_(?:query_|body_)?arguments?\b|cgi\.FieldStorage\b")
_REFERER = re.compile(r"(?i)referr?er")     # the browser fills it in: nobody can choose it for somebody else
_HARMLESS = re.compile(
    r"(?:int|float|bool|len|ord|abs|round|sum|hash|id|range|hex|bin|type|isinstance|hasattr|__\w+__"
    r"|(?:datetime|time|uuid|math|secrets|platform|tempfile|calendar|decimal|ipaddress|string(?!\.Template))\.\w+|random\.SystemRandom"
    r"|sys\.(?:executable|prefix|exec_prefix|platform|version\w*|maxsize)|shlex\.(?:quote|join)|pipes\.quote|re\.escape"
    r"|urllib\.parse\.quote\w*|os\.(?:sep|linesep|name|devnull|curdir|pardir|pathsep|getpid|getcwd|cpu_count|getuid|getgid))\b")
# Gives back what it gets, maybe in another form.
_PASSES = re.compile(
    r"str|bytes|repr|list|tuple|set|dict|sorted|reversed|next|iter|enumerate|zip|map|filter|max|min|format|(?:io\.|codecs\.)?open"
    r"|os\.path\.(?:join|abspath|normpath|realpath|expanduser|expandvars|dirname)|os\.fspath|pathlib\.(?:Pure)?Path"
    r"|urllib\.parse\.(?:unquote\w*|urljoin|urlparse|urlsplit|parse_qs\w*)|base64\.\w*decode\w*|json\.loads?|codecs\.decode"
    r"|binascii\.\w+|textwrap\.dedent|copy\.(?:deep)?copy|io\.(?:String|Bytes)IO|getattr")
_KEEPS = frozenset("""
    get getlist pop copy items keys values read readline readlines getvalue strip lstrip rstrip split rsplit splitlines partition
    rpartition lower upper title capitalize casefold swapcase replace encode decode removeprefix removesuffix ljust rjust center
    zfill expandtabs translate joinpath with_suffix with_name resolve absolute expanduser as_posix open
""".split())
# Its name says that it makes the value harmless.
_QUOTING = re.compile(r"(?i)(?!.*un(?:quote|escape))\w*(?:quote|escape|sanitize)\w*|qn")
_ADDS = {"append", "extend", "add", "insert", "appendleft", "update", "setdefault"}

# A function whose name sounds like a check.
_CHECK = re.compile(r"(?i)\w*(?:valid|allow|safe|sanit|permit|trust|match|check|verif|whitelist)\w*|startswith|fullmatch|is_relative_to"
                    r"|is(?:digit|alnum|alpha|decimal|numeric|identifier|subset)|commonpath|commonprefix")
_ENDS = re.compile(r"abort|_?exit|quit")
_ROUTE = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket"}
_PAGES = {"flask", "quart", "bottle"}       # a route that returns a text returns a page
_NUMBER_SPEC = re.compile(r"[^%]*[dfFeEgGxXobn%]|%.*")
_NUMBER_TYPE = re.compile(r"(?:typing\.)?(?:Optional\[|Annotated\[)?(?:int|float|bool|(?:uuid\.)?UUID|(?:datetime\.)?(?:date|time)\w*|(?:decimal\.)?Decimal)\b")
_TEXT_TYPE = re.compile(r"(?:str|bytes|Any)\b|(?:typing\.)?(?:Optional|Annotated|List|list|Union)\[str\b")
_SECRET_NAME = re.compile(
    r"(?i)(?<![a-z])(?<!max_)(?<!min_)(?<!next_)(?<!mask_)(?<!pad_)(?:token|nonce|salt|otp|csrf)(?!s|_?ids?\b|_type|_len|_count|i[zs])"
    r"|passw(?:or)?d|secret|session\w*(?:\[|_?(?:id|key|token))|(?:api|access|private|encryption|signing)_?key|(?:verif\w*|reset|invite|auth|pin)_?code")


class Reading(NamedTuple):
    hits: Dict[int, List[Tuple[str, int, str]]]     # line -> (rule, column, confidence; "" is the rule's own)
    prose: Set[int]                                 # lines of docstrings, which are comments


class _TooMuch(Exception):
    """A file made to take long."""


def _marks(text: str) -> str:
    """What is left of a value when its text is not known any more: x[2:], x.upper()."""
    if text in _ONE_MARK:
        return text
    return "".join(m for m in (OUTSIDE, UNKNOWN, QUOTED, RANDOM) if m in text) or FIXED


def _strength(text: str) -> int:
    return 3 if OUTSIDE in text else 2 if UNKNOWN in text or QUOTED in text else 1 if RANDOM in text else 0


def _join(parts: Iterable[str]) -> str:
    out, size, rest = [], 0, ""
    for part in parts:
        if size + len(part) <= _LONGEST:
            out.append(part)
            size += len(part)
        else:
            rest = _marks(rest + _marks(part))
    return "".join(out) + rest


def _short(text: str) -> str:
    return text if len(text) < 500 and ITEM not in text else _marks(text)


def _first(text: str) -> str:
    """The first item of a list, or the text itself."""
    return text.split(ITEM, 2)[1] if text.startswith(ITEM) else text


def _percent(template: str, values: List[str]) -> str:
    """template % values"""
    left, rest = iter(values), _marks("".join(values))

    def fill(m) -> str:
        if m[0] == "%%":
            return "%"
        value = rest if m[1] else next(left, rest)
        return FIXED if m[2] in "diouxXeEfFgGc" else _short(value)
    return _join([re.sub(r"%(?:%|(\(\w*\))?[-#0 +]*[\d*]*(?:\.[\d*]+)?([a-zA-Z]))", fill, template)])


def _format(template: str, args: List[str], named: Dict[Optional[str], str]) -> str:
    """template.format(*args, **named)"""
    left, rest = iter(args), _marks("".join(args) + "".join(named.values()))

    def fill(m) -> str:
        if m[1] is None:
            return m[0][0]
        field, _, spec = m[1].partition(":")
        field = re.split(r"[.\[!]", field)[0]
        if not field:
            value = next(left, rest)
        elif field.isdecimal() and len(field) < 5 and int(field) < len(args):
            value = args[int(field)]
        else:
            value = named.get(field, rest)
        return FIXED if _NUMBER_SPEC.fullmatch(spec) else _short(value)
    return _join([re.sub(r"\{\{|\}\}|\{([^{}]*)\}", fill, template)])


def _leaves(body: List[ast.stmt]) -> bool:
    """The code after this block does not run if the block did."""
    last = body[-1] if body else None
    if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
        func = last.value.func
        return bool(_ENDS.fullmatch(getattr(func, "attr", getattr(func, "id", ""))))
    return isinstance(last, (ast.Return, ast.Raise))


def _look_up(table: dict, path: str, last: str):
    """By full name; by its last two parts, for a module inside another (six.moves.cPickle, .compat.pickle);
    or only by the last, unless it is a function of the project."""
    if path.startswith("$"):
        return table.get("*." + last)
    return table.get(path) or table.get(".".join(path.split(".")[-2:])) or not path.startswith(".") and table.get("*." + last)


@lru_cache(maxsize=10_000)
def _by_name(path: str) -> Optional[str]:
    """What a full name holds, as far as the name says."""
    if _REQUEST.match(path):
        return UNKNOWN if _REFERER.search(path) else OUTSIDE
    if _HARMLESS.match(path) or path.rpartition(".")[2].isupper():
        return FIXED
    return RANDOM if path.startswith("random.") else None


def _is_off(call: ast.Call, name: str) -> bool:
    return any(k.arg == name and isinstance(k.value, ast.Constant) and k.value.value is False for k in call.keywords)


class _Reader(ast.NodeVisitor):
    """Goes through the file in the order it runs. Visiting an expression gives the text of its value."""

    def __init__(self):
        self.how: Dict[type, Callable[[ast.AST], str]] = {}
        self.names: Dict[str, str] = {}                     # what an import or a definition made of a name
        self.modules: Set[str] = set()
        self.known: Dict[str, Optional[str]] = {}           # what each variable holds: "$x", "$self.x", "$x['key']"
        self.before: List[Dict[str, Optional[str]]] = []    # for each open block, what its variables held before it
        self.made_of: Dict[str, Set[str]] = {}              # variables given to the call that made this one
        self.hits: Dict[Tuple[int, int, str], str] = {}
        self.prose: Set[int] = set()
        self.inner = 0              # inside a text that is still being put together
        self.inside = ""            # in the arguments of a "message" (print, log...) or of an "hmac"
        self.instead = False        # in an `except`, where what did not work is replaced
        self.in_class = False
        self.function = ""
        self.page = False           # in a function whose text goes to a browser
        self.budget = _BUDGET

    # Names and what they hold

    def path(self, node: ast.AST) -> str:
        """The full name of what an expression stands for: "os.system", "$row['id']", "pathlib.Path().open".
        "$" marks a variable, which can have the name of a module."""
        parts: List[str] = []
        for _ in range(_DEEPEST):
            if isinstance(node, ast.Name):
                variable = "$" + node.id
                start = variable if self.known.get(variable) is not None else self.names.get(node.id, node.id)
                return start + "".join(reversed(parts))
            if isinstance(node, ast.Attribute):
                parts.append("." + node.attr)
                node = node.value
            elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                parts.append(f"[{node.slice.value!r:.80}]")
                node = node.value
            elif isinstance(node, ast.Call):
                parts.append("()")
                node = node.func
            else:
                break
        return ""

    def set(self, name: str, text: Optional[str]) -> None:
        if self.before:
            self.before[-1].setdefault(name, self.known.get(name))
        self.known[name] = text

    def named(self, path: str) -> Optional[str]:
        text = self.known.get(path)
        return _by_name(path) if text is None else text

    def visit(self, node: ast.AST) -> str:
        how = self.how.get(type(node))
        if how is None:
            how = self.how[type(node)] = getattr(self, "visit_" + type(node).__name__, self.generic_visit)
        return how(node)

    def spend(self, text: str) -> str:
        self.budget -= len(text)
        if self.budget < 0:
            raise _TooMuch
        return text

    # Findings

    def hit(self, rule: str, node: ast.AST, text: str = UNKNOWN) -> None:
        """`text`: the value that makes it a finding. One from a request leaves no doubt; a fixed one hardly matters."""
        confidence = {3: "HIGH", 2: ""}.get(_strength(text), "LOW")
        self.hits.setdefault((node.lineno, node.col_offset, rule), confidence)

    def built(self, node: ast.AST, text: str) -> str:
        """A text put together here. Gives it back, and what was reported does not count again when the text goes
        into a longer one."""
        if self.inner or self.inside == "message" or _strength(text) < 2:
            return text
        self.spend(text)
        words = _SQL.search(text)
        on_tables = words and (words[2] or words[4])
        if words and (words[1] or words[3]):
            words = _FROM.search(text, words.end())
        if words:
            strongest = 0
            for hole in _HOLE.finditer(text, words.end()):
                is_name = hole[0] != OUTSIDE and _NAME_COMES.search(text[max(0, hole.start() - 80):hole.start()])
                strongest = max(strongest, 1 if is_name else _strength(hole[0]))
            if strongest == 3 or strongest and not on_tables:
                self.hit("CS-INJ-005", node, {1: FIXED, 2: UNKNOWN, 3: OUTSIDE}[strongest])
                return re.sub("[\x03\x04\x06]", FIXED, text)
        ldap = _LDAP.search(text)
        if ldap:
            self.hit("CS-INJ-013", node, ldap[1])
            return re.sub("[\x03\x04]", FIXED, text)
        return text

    def check(self, node: ast.Call, path: str, last: str, owner: str, args: List[str], named: Dict[Optional[str], str]) -> None:
        options = {k.arg: k for k in node.keywords}
        shell = options.get("shell")
        if last not in _LOOKED_AT and shell is None:
            return
        given = args[0] if args else next((named[k] for k in _FIRST if k in named), UNKNOWN if named else None)
        rule, least = _look_up(_RUNS, path, last) or ("", 0)
        if rule == "CS-DES-002":
            loader = options["Loader"].value if "Loader" in options else node.args[1] if len(node.args) > 1 else None
            if loader is not None and re.search("Safe|BaseLoader", self.path(loader)):
                rule = ""
        if rule and given is not None and _strength(given) >= least:
            self.hit(rule, node, given)
        if shell is not None and isinstance(shell.value, ast.Constant) and shell.value.value:
            if given is None or _strength(given) >= 2:
                self.hit("CS-INJ-003", shell, given or UNKNOWN)
        elif path.startswith("subprocess.") and given and _SHELL_C.match(given):
            self.hit("CS-INJ-003", node, given)
        if (_WEAK_HASH.fullmatch(path) or path == "hashlib.new" and _WEAK_HASH_NAME.fullmatch(given or "")) and not _is_off(node, "usedforsecurity"):
            self.hit("CS-CRY-001", node)
        if last in _COOKIES:
            for flag in ("secure", "httponly"):
                if _is_off(node, flag):
                    self.hit("CS-SES-002", options[flag])
            if RANDOM in "".join(args[1:2]) + named.get("value", ""):
                self.hit("CS-CRY-003", node)
        at = _XPATH.get(last, _XPATH.get(path))
        query = args[at] if at is not None and len(args) > at else ""
        if _strength(query) == 3 or _IN_QUERY.search(query):
            self.hit("CS-INJ-014", node, query)
        rule = _look_up(_WITH_REQUEST, path, last)
        if last in _FILE_METHODS and OUTSIDE in owner:
            self.hit("CS-PTH-001", node, OUTSIDE)
        elif last == "save" and OUTSIDE in owner and OUTSIDE in (given or ""):
            self.hit("CS-UPL-001", node, OUTSIDE)
        elif rule and given and OUTSIDE in given:
            kind = "".join(named.get(k, "") for k in ("content_type", "mimetype", "media_type"))
            if rule in ("CS-SSR-001", "CS-RED-002") and not _CHOOSES_HOST.match(given):
                return
            if rule == "CS-XSS-006" and (kind and "html" not in kind or OUTSIDE not in _first(given)
                                         or last not in ("Markup", "mark_safe") and not given.strip(_MARKS)):
                return
            self.hit(rule, node, given)

    # Expressions

    def whole(self, node: ast.AST) -> str:
        """Visits a text that is not a part of the one around it: an item of a list, an argument."""
        inner, self.inner = self.inner, 0
        text = self.visit(node)
        self.inner = inner
        return text

    def generic_visit(self, node: ast.AST) -> str:
        for child in ast.iter_child_nodes(node):
            self.visit(child)
        return UNKNOWN

    def visit_Load(self, node: ast.AST) -> str:
        return FIXED
    visit_Store = visit_Del = visit_Load

    def visit_Constant(self, node: ast.Constant) -> str:
        value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
        return value[:_LONGEST].translate(_NO_MARKS) if isinstance(value, str) else FIXED

    def visit_Name(self, node: ast.Name) -> str:
        text = self.known.get("$" + node.id)
        if text is None:
            text = self.named(self.mention(node, self.names.get(node.id, node.id)))
        return UNKNOWN if text is None else text

    def mention(self, node: ast.AST, path: str) -> str:
        """A weak hash given to somebody: digest=hashlib.sha1. In an HMAC it still holds."""
        if path in ("hashlib.md5", "hashlib.sha1") and self.inside != "hmac":
            self.hit("CS-CRY-001", node)
        return path

    def visit_Attribute(self, node: ast.Attribute) -> str:
        whole = self.visit(node.value)
        if isinstance(node, ast.Subscript):
            self.visit(node.slice)
        text = self.named(self.mention(node, self.path(node)))
        return _marks(whole) if text is None else text
    visit_Subscript = visit_Attribute

    def visit_Starred(self, node: ast.Starred) -> str:
        return _marks(self.visit(node.value))

    def visit_Await(self, node: ast.AST) -> str:
        return self.visit(node.value)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> str:
        text = self.visit(node.value)
        self.assign(node.target, text)
        return text

    def visit_Compare(self, node: ast.AST) -> str:
        self.generic_visit(node)
        return FIXED

    def visit_UnaryOp(self, node: ast.UnaryOp) -> str:
        text = self.visit(node.operand)
        return FIXED if isinstance(node.op, ast.Not) else _marks(text)

    def visit_BoolOp(self, node: ast.BoolOp) -> str:
        return max([self.visit(v) for v in node.values], key=_strength)

    def visit_IfExp(self, node: ast.IfExp) -> str:
        self.visit(node.test)
        with self.apart():
            self.trust(node.test)
            return max(self.visit(node.body), self.visit(node.orelse), key=_strength)

    def visit_List(self, node: ast.List) -> str:
        return _join(ITEM + self.whole(item) for item in node.elts)
    visit_Tuple = visit_Set = visit_List

    def visit_Dict(self, node: ast.Dict) -> str:
        for key in node.keys:
            if key is not None:
                self.whole(key)
        return _join(ITEM + self.whole(value) for value in node.values)

    def visit_ListComp(self, node: ast.ListComp) -> str:
        with self.apart():
            for part in node.generators:
                self.assign(part.target, _marks(self.whole(part.iter)))
                for test in part.ifs:
                    self.whole(test)
            if isinstance(node, ast.DictComp):
                self.whole(node.key)
                return ITEM + self.whole(node.value)
            return ITEM + self.whole(node.elt)
    visit_SetComp = visit_GeneratorExp = visit_DictComp = visit_ListComp

    def visit_Lambda(self, node: ast.Lambda) -> str:
        with self.apart():
            self.parameters(node.args)
            self.visit(node.body)
        return UNKNOWN

    def visit_JoinedStr(self, node: ast.JoinedStr) -> str:
        return self.built(node, _join([self.visit(v) for v in node.values]))

    def visit_FormattedValue(self, node: ast.FormattedValue) -> str:
        text = self.visit(node.value)
        spec = self.visit(node.format_spec) if node.format_spec else ""
        return FIXED if _NUMBER_SPEC.fullmatch(spec) else text if node.conversion == -1 else _marks(text)

    def visit_BinOp(self, node: ast.BinOp) -> str:
        first, others = node, []
        while isinstance(first, ast.BinOp) and isinstance(first.op, ast.Add):   # a + b + c... can be long
            others.append(first.right)
            first = first.left
        self.inner += 1
        if others:
            text = _join([self.visit(part) for part in (first, *reversed(others))])
        else:
            left, right = self.visit(node.left), self.visit(node.right)
            if isinstance(node.op, ast.Mod) and "%" in left:
                text = _percent(self.spend(left), right.split(ITEM)[1:] if isinstance(node.right, ast.Tuple) else [right])
            else:
                text = _marks(left + right)     # a number, or a pathlib.Path: folder / name
        self.inner -= 1
        return self.built(node, text)

    def visit_Call(self, node: ast.Call) -> str:
        func, path = node.func, self.path(node.func)
        last = func.attr if isinstance(func, ast.Attribute) else path.rpartition(".")[2]
        outer, owner = self.inside, ""
        if isinstance(func, ast.Attribute):
            owner = self.visit(func.value) if last == "format" else self.whole(func.value)
        elif not isinstance(func, ast.Name):
            self.whole(func)
        self.inside = "message" if _MESSAGE.fullmatch(last) else "hmac" if path.startswith("hmac.") or _is_off(node, "usedforsecurity") else ""
        args = [self.whole(a) for a in node.args]
        named = {k.arg: self.whole(k.value) for k in node.keywords}
        self.inside = outer
        self.check(node, path, last, owner, args, named)
        return self.result(node, path, last, owner, args, named)

    def result(self, node: ast.Call, path: str, last: str, owner: str, args: List[str], named: Dict[Optional[str], str]) -> str:
        """What a call gives back."""
        method = last if isinstance(node.func, ast.Attribute) else ""
        if method == "format" and owner.strip(_MARKS):
            return self.built(node, _format(self.spend(owner), args, named))
        elif method == "join" and args and not path.startswith("os.path."):
            items = self.spend(args[0]).lstrip(ITEM)
            return self.built(node, _join([items.replace(ITEM, owner)]) if len(owner) < 20 else _marks(owner + items))
        elif method in _ADDS:
            whole = self.path(node.func.value)
            if whole.startswith("$"):
                self.set(whole, _join([self.known.get(whole) or "", "" if last in ("extend", "update") else ITEM, *args[-1:]]))
            return UNKNOWN
        elif method == "replace" and args and _QUOTES.fullmatch(args[0]):
            return re.sub("[\x03\x04]", QUOTED, _marks(owner))
        by_name = _by_name(path)
        if OUTSIDE in owner or by_name == OUTSIDE:
            as_type = next((self.path(k.value) for k in node.keywords if k.arg == "type"), "")
            if as_type in ("int", "float", "bool"):
                return FIXED
            return UNKNOWN if args and _REFERER.search(args[0]) else OUTSIDE
        if by_name is not None or _QUOTING.fullmatch(last):
            return by_name or FIXED
        if path == "str" and args:
            return args[0]
        given = _marks(owner + "".join(map(_marks, (*args, *named.values()))))
        if _PASSES.fullmatch(path) or method in _KEEPS:
            return given
        return UNKNOWN + RANDOM if RANDOM in given else UNKNOWN

    # Statements

    @contextmanager
    def apart(self):
        """What is assigned inside does not go out."""
        self.before.append({})
        yield
        self.known.update(self.before.pop())

    def run(self, body: List[ast.stmt]) -> None:
        for node in body:
            self.visit(node)

    def fork(self, *blocks: List[ast.stmt]) -> None:
        """Only one of the blocks runs, so after them a variable holds the worst that one of them left."""
        ends = []
        for body in blocks:
            with self.apart():
                self.run(body)
                if not _leaves(body):
                    ends.append({name: self.known.get(name) for name in self.before[-1]})
        for name in {name: 0 for end in ends for name in end}:
            left = [text for text in (end.get(name, self.known.get(name)) for end in ends) if text is not None]
            self.set(name, max(left, key=_strength, default=None))

    def trust(self, test: ast.expr) -> None:
        """After `if name in ALLOWED`, `if is_safe(name)` or `if urlparse(name).netloc` somebody did look at what
        came in: it may still be wrong, but it is no longer for sure. After `if "'" in name` it is quoted."""
        left: List[Tuple[ast.AST, str]] = [(test, "")]
        while left:
            part, now = left.pop()
            if isinstance(part, ast.Compare) and isinstance(part.ops[0], (ast.In, ast.NotIn)):
                now = QUOTED if isinstance(part.left, ast.Constant) and _QUOTES.fullmatch(str(part.left.value)) else UNKNOWN
            elif (isinstance(part, ast.Call) and _CHECK.fullmatch(getattr(part.func, "attr", getattr(part.func, "id", "")))
                  or isinstance(part, ast.Attribute) and part.attr in _OF_A_URL):
                now = now or UNKNOWN
            path = self.path(part) if now and isinstance(part, (ast.Name, ast.Attribute, ast.Subscript)) else ""
            if path:
                if isinstance(part, ast.Name) and path == part.id:
                    path = "$" + path       # nothing is known about it yet
                for name in (path, *self.made_of.get(path, ())):
                    text = self.named(name) or UNKNOWN
                    if OUTSIDE in text or now == QUOTED and UNKNOWN in text:
                        self.set(name, re.sub("[\x03\x04]", now, text))
            left += [(child, now) for child in ast.iter_child_nodes(part)]

    def assign(self, target: ast.expr, text: str) -> None:
        if RANDOM in text and isinstance(target, (ast.Name, ast.Attribute, ast.Subscript)) and _SECRET_NAME.search(ast.unparse(target)):
            self.hit("CS-CRY-003", target)
            text = text.replace(RANDOM, FIXED)      # once is enough
        if isinstance(target, (ast.Tuple, ast.List)):
            items = self.spend(text).split(ITEM)[1:]
            for i, part in enumerate(target.elts):
                self.assign(part, items[i] if len(items) == len(target.elts) else _marks(text))
            return
        if isinstance(target, ast.Starred):
            target, text = target.value, _marks(text)
        if isinstance(target, ast.Name):
            if self.instead and target.id in self.names:    # except ImportError: yaml = None
                return
            self.set("$" + target.id, text)
            if self.in_class:
                self.set("$self." + target.id, text)
                self.set("$cls." + target.id, text)
        elif isinstance(target, (ast.Attribute, ast.Subscript)):
            self.visit(target)
            name, whole = self.path(target), self.path(target.value)
            if name:
                self.set(name, text)
            if isinstance(target, ast.Subscript) and whole.startswith("$"):
                self.set(whole, _join([self.known.get(whole) or "", ITEM, text]))

    def visit_Assign(self, node: ast.Assign) -> None:
        text = self.visit(node.value)
        for target in node.targets:
            self.assign(target, text)
            if isinstance(target, ast.Name) and isinstance(node.value, ast.Call):
                given = (*node.value.args, getattr(node.value.func, "value", None))
                self.made_of["$" + target.id] = {"$" + a.id for a in given if isinstance(a, ast.Name)}

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self.assign(node.target, self.visit(node.value))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.inner += 1
        added, old = self.visit(node.value), self.visit(node.target)
        self.inner -= 1
        text = _join((old, added)) if isinstance(node.op, ast.Add) else _marks(old + added)
        self.assign(node.target, self.built(node, text))

    def visit_Return(self, node: ast.Return) -> None:
        text = self.visit(node.value) if node.value is not None else ""
        if RANDOM in text and _SECRET_NAME.search(self.function):
            self.hit("CS-CRY-003", node)
        if isinstance(node.value, ast.Tuple):       # body, status
            text = _first(text)
        if self.page and OUTSIDE in text and ITEM not in text and text.strip(_MARKS + " "):
            self.hit("CS-XSS-006", node, OUTSIDE)

    def visit_Expr(self, node: ast.Expr) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            self.prose.update(range(node.lineno, node.end_lineno + 1))
        else:
            self.visit(node.value)

    def visit_If(self, node: ast.If) -> None:
        blocks = []
        while True:
            self.visit(node.test)
            self.trust(node.test)
            blocks.append(node.body)
            if len(node.orelse) != 1 or not isinstance(node.orelse[0], ast.If):
                return self.fork(*blocks, node.orelse)
            node = node.orelse[0]       # elif

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        self.trust(node.test)
        self.fork(node.body, [])
        self.run(node.orelse)

    def visit_For(self, node: ast.For) -> None:
        self.assign(node.target, _marks(self.visit(node.iter)))
        self.fork(node.body, [])
        self.run(node.orelse)
    visit_AsyncFor = visit_For

    def visit_With(self, node: ast.With) -> None:
        for item in node.items:
            text = self.visit(item.context_expr)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, _marks(text))
        self.run(node.body)
    visit_AsyncWith = visit_With

    def visit_Try(self, node: ast.Try) -> None:
        self.run(node.body)
        for handler in node.handlers:
            if handler.name:
                self.set("$" + handler.name, UNKNOWN)
            instead, self.instead = self.instead, True
            self.fork(handler.body, [])
            self.instead = instead
        self.run(node.orelse)
        self.run(node.finalbody)
    visit_TryStar = visit_Try

    def visit_Match(self, node: ast.AST) -> None:
        self.visit(node.subject)
        self.fork(*(case.body for case in node.cases), [])

    def visit_Assert(self, node: ast.Assert) -> None:
        self.visit(node.test)
        self.trust(node.test)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            name = alias.asname or alias.name.partition(".")[0]
            self.modules.add(alias.name.partition(".")[0])
            self.define(name, alias.name if alias.asname else name)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        self.modules.add((node.module or "").partition(".")[0])
        for alias in node.names:
            self.define(alias.asname or alias.name, "." * node.level + (node.module or "") + "." + alias.name)

    def define(self, name: str, path: str) -> None:
        if self.instead and name in self.names:
            return
        self.names[name] = path
        if self.known.get("$" + name) is not None:
            self.set("$" + name, None)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for part in (*node.decorator_list, *node.bases, *node.keywords):
            self.visit(part)
        base = self.path(node.bases[0]) if node.bases else ""
        in_class, self.in_class = self.in_class, True
        with self.apart():
            self.run(node.body)
            shared = {name[5:]: self.known.get(name) for name in self.before[-1] if name.startswith("$self.")}
        self.in_class = in_class
        for name, text in shared.items():
            self.set("." + node.name + name, text)
        # class Loader(yaml.SafeLoader) is as good as its base
        self.define(node.name, base if base.startswith("yaml.") else "." + node.name)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        for part in (*node.decorator_list, *node.args.defaults, *node.args.kw_defaults):
            if part is not None:
                self.visit(part)
        state = self.in_class, self.function, self.page
        if not self.in_class:
            self.define(node.name, "." + node.name)     # no longer the builtin or the import with that name
        route = next((d for d in node.decorator_list if isinstance(d, ast.Call) and d.args
                      and getattr(d.func, "attr", "") in _ROUTE and isinstance(d.args[0], ast.Constant)), None)
        self.in_class, self.function = False, node.name
        self.page = route is not None and not _PAGES.isdisjoint(self.modules)
        with self.apart():
            self.parameters(node.args, str(route.args[0].value) if route else None)
            self.run(node.body)
        self.in_class, self.function, self.page = state
    visit_AsyncFunctionDef = visit_FunctionDef

    def parameters(self, args: ast.arguments, route: Optional[str] = None) -> None:
        """`route`: the address that the function answers. Its variable parts come from the request."""
        names = [*args.posonlyargs, *args.args, *args.kwonlyargs]
        last = names[len(names) - len(args.defaults):len(names)] if not args.kwonlyargs else []
        injected = {a.arg for a, value in zip(last, args.defaults)
                    if isinstance(value, ast.Call) and self.path(value.func).endswith(("Depends", "Security"))}
        for arg in names:
            kind = ast.unparse(arg.annotation) if arg.annotation is not None else ""
            text = UNKNOWN
            if _NUMBER_TYPE.match(kind) or route and re.search(rf"<(?:int|float|uuid)\b[^:>]*:{arg.arg}>", route):
                text = FIXED
            elif route is not None and arg.arg not in injected and (not kind or _TEXT_TYPE.match(kind)):
                if "fastapi" in self.modules or re.search(rf"[<{{:]{arg.arg}[:}}>]", route):
                    text = OUTSIDE
            self.set("$" + arg.arg, text)
        for more in (args.vararg, args.kwarg):
            if more is not None:
                self.set("$" + more.arg, UNKNOWN)
        if [a.arg for a in names] == ["event", "context"]:      # AWS Lambda
            self.set("$event", OUTSIDE)


def _worth_reading(text: str) -> bool:
    return bool(_SINKS.search(text) or _FROM_OUTSIDE.search(text) and _SINKS_OF_REQUESTS.search(text))


def read_python(text: str) -> Optional[Reading]:
    """None: it cannot be read, and the line rules have to do."""
    if not _worth_reading(text):
        return Reading({}, set())
    if sum(map(text.count, "\n;,.([{=<>")) > _PARTS:
        return None
    # Python 3.10 has no limit of its own, and a sum with 30,000 terms would take the whole program down.
    if sys.version_info < (3, 11) and sum(map(text.count, "+-*/%@&|^.([<>")) > _CHAIN:
        return None
    text = text.lstrip("\ufeff")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")     # about the code that is read: "\d" in a text
            tree = ast.parse(text)
        reader = _Reader()
        reader.run(tree.body)
    except Exception:       # not Python, too deep, made to take long... and no file should stop the scan
        return None
    lines = text.split("\n")
    hits: Dict[int, List[Tuple[str, int, str]]] = {}
    for (line, column, rule), confidence in sorted(reader.hits.items()):
        # `ast` counts bytes
        start = len(lines[line - 1].encode("utf-8")[:column].decode("utf-8", "ignore"))
        hits.setdefault(line, []).append((rule, start, confidence))
    return Reading(hits, reader.prose)

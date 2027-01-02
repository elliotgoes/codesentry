# rules_db.py
# Rule database: every check CodeSentry can perform lives here.

import re
from dataclasses import dataclass
from typing import Callable, Optional, FrozenSet

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3}  # also the levels of confidence

CODE_EXTS = frozenset({
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".kt", ".c", ".cpp", ".cc",
    ".h", ".hpp", ".cs", ".php", ".rb", ".go", ".rs", ".sh", ".lua", ".gd",
    ".vue", ".svelte", ".ejs", ".erb", ".twig", ".cshtml", ".jsp", ".aspx",
})
PY = frozenset({".py"})
JS = frozenset({".js", ".ts", ".jsx", ".tsx"})
C_LIKE = frozenset({".c", ".cpp", ".cc", ".h", ".hpp"})
JAVA = frozenset({".java", ".kt"})
CONFIG_EXTS = frozenset({".json", ".yml", ".yaml", ".ini", ".cfg", ".conf",
                         ".properties", ".toml", ".xml", ".env", ".config", ".tf"})


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    cwe: str
    pattern: "re.Pattern"
    fix: str
    secret: bool = False
    exts: Optional[FrozenSet[str]] = None  # None = every scanned file
    # Extra test on each match; returning False drops it. For what a regex
    # cannot say alone (placeholders, passphrases).
    check: Optional[Callable[["re.Match"], bool]] = None
    # Secret rules mask the `secret` group of the match (or the whole match).
    # `reveal` keeps that many leading characters when they are a fixed public
    # prefix that only names the token type ("AKIA", "ghp_").
    reveal: int = 0
    # How sure it is that what the rule sees is a problem. HIGH: the line itself is the mistake (a key
    # of a known format, a check turned off). MEDIUM: it depends on data the line does not show
    # (eval, innerHTML). LOW: a place to look at. It says nothing about the damage: that is `severity`.
    confidence: str = "HIGH"
    # A test on each match; False means one level of confidence less.
    sure: Optional[Callable[["re.Match"], bool]] = None


def _r(rid, name, sev, cwe, regex, fix, secret=False, exts=None, check=None, reveal=0,
       confidence="HIGH", sure=None):
    return Rule(rid, name, sev, cwe, re.compile(regex), fix, secret, exts, check, reveal, confidence, sure)


make_rule = _r  # public name for the extra rule packs

# The words that name a secret. "pass" is apart because it is also a test result
# and a step: it counts only as the last word of the key (pass, DB_PASS, smtpPass),
# never in bypass, by_pass, pass_rate or passport.
_KEYWORD = r"(?i:password|passwd|pwd|senha|secret|api[_-]?key|token|auth)"
_PASS = r"(?<!(?i:by))(?<!(?i:by[_-]))(?i:pass)(?!\w)"

# The key of a hardcoded secret (CS-SEC-007 and CS-SEC-024). It may be quoted
# ({"password": ...}), prefixed (DB_PASSWORD, client_secret, x-api-key) or
# camelCase (clientSecret); the keyword must start the key or follow "_", "-"
# or a lower-to-upper case change. The bounded repeats keep the scan linear on
# long minified lines.
SECRET_KEY = (r"(?<![A-Za-z0-9])(?P<key>(?:[A-Za-z0-9_-]{0,40}?(?:[_-]|(?<=[a-z0-9])(?=[A-Z])))?"
              r"(?:" + _KEYWORD + r"\w{0,40}|" + _PASS + r"))")


# ------------------------------------------------------------ placeholders
# Short hints that also live inside real words ("Contest", "latest", "todos")
# only count as a whole token of the value; "<" only at its start
# ("<your-password>"). The other hints still count anywhere in the value.
_WORD_HINTS = frozenset({"test", "todo"})
_PREFIX_HINTS = frozenset({"<"})


def is_placeholder(value: str) -> bool:
    """True when a secret's value is clearly a placeholder (see PLACEHOLDER_HINTS)."""
    low = value.strip().lower()
    tokens = set(re.split(r"[^a-z0-9]+", low))
    for hint in PLACEHOLDER_HINTS:
        if hint in _WORD_HINTS:
            if hint in tokens:
                return True
        elif hint in _PREFIX_HINTS:
            if low.startswith(hint):
                return True
        elif hint in low:
            return True
    return False


# ------------------------------------------------------------ not the secret
# A key that talks about a secret, or a value that is something else. Labelled lines of real code
# showed which ones give most of the false alarms.

_WORD_BREAK = re.compile(r"[^A-Za-z0-9]+|(?<=[a-z0-9])(?=[A-Z])")
# The last word of a key says what it holds: token_url, passwordHash, auth_mode, basic_auth_user.
_HOLDS_OTHER = frozenset("""
    hash hashed name names url uri path file filename type id ids label title placeholder hint column
    header enable enabled disabled policy provider method scheme strategy plugin endpoint fqdn
    expiry expires ttl issuer scope scopes length format prefix suffix message error description desc
    text regex pattern status mode volume domain host server app apps module class page view route
    count limit reset algorithm realm variable encryption port dir user username login email required
    timeout version alg audience rotation validity within seconds minutes hours days age namespace
""".split())
_ABOUT = frozenset({"label", "title", "has", "is"})  # as the first word: labelPassword, isToken
# Words that only begin like "auth" and "token".
_LOOKALIKE = re.compile(r"(?i)author(?!i[sz])|tokeni[sz]")
_ONLY_LETTERS = re.compile(r"(?i)[^a-z0-9]")

# Code between two quotes: a call, a template, "#{x}", "$user->token", "' + x", "bearer {token}".
_CODE = re.compile(r"(?<!\w)[A-Za-z_]{3,}\([\w.,'\" ]*\)|\$t?\(|[$#]\{|\{\{|\{\$|\$\w+->|=>|<%|^null$|^\)+[.,;+ ]|^[`'\"]?\s*\+ "
                   r"|^(?i:bearer|basic|token) [{<(%]")
# The name of a setting: form.password.label, messages.properties, or a kind of token in an editor
# ("keyword.$0"). Not a version, a JWT or another random value: a name has at most one number in the middle of a word.
_DOTTED_PART = r"[A-Za-z_-]{0,40}(?:\d[A-Za-z_-]{1,40})?\d{0,3}"
DOTTED_NAME = r"(?!v\d|ey)[a-z_]" + _DOTTED_PART + r"(?:\.(?:[a-zA-Z_]|\$\d)" + _DOTTED_PART + r")+\.?"
_DOTTED_NAME = re.compile(DOTTED_NAME)
_PATH = re.compile(r"(?:\.{0,2}|~)/[\w.-]+(?:/[\w.-]*)*")
_CONSTANT = re.compile(r"[A-Z]+(?:_[A-Z]+)+")  # the name of a variable: DB_PASSWORD
# What is stored to check a password, not the password: $2b$10$..., {SHA}...
PASSWORD_HASH = re.compile(r"\$(?:2[abxy]?|5|6|argon2\w*|pbkdf2\S*|scrypt|apr1|1)\$"
                           r"|(?:pbkdf2_sha\d+|bcrypt|argon2)\$|\{(?:SSHA|SHA|MD5|bcrypt|CRYPT)\}")
# Hidden on purpose: "******", "[REDACTED]", "{password}".
_HIDDEN = re.compile(r"\*{3}.*|[\[<{(]{0,3}[*#xX.\-_ ]{3,}|[\[<{].*[\]>}]|.*(?i:omitted|redacted).*")
# A state or a type, not a value: http_tokens = "required" (what AWS recommends), password: "string".
_STATE = re.compile(r"(?i)string|boolean|number|integer|object|required|optional|(?:en|dis)abled|invalid|expired|missing"
                    r"|unknown|hidden|header|cookie|bearer")
_ACCENTED_WORD = re.compile(r"[^\W\d_]+[ .]*")  # "contrase\u00f1a"


def names_something_else(key: str) -> bool:
    """token_url, passwordHash, tokenizer: the key does not say that its value is a secret."""
    words = [w.lower() for w in _WORD_BREAK.split(key) if w]
    return bool(_LOOKALIKE.search(key)) or bool(words) and (words[-1] in _HOLDS_OTHER or words[0] in _ABOUT)


def _is_something_else(key: str, value: str) -> bool:
    """Code, a path, a name, a state, a password hash, or text in another language."""
    if value.endswith(":") or any(c > "\u02ff" and c.isalpha() for c in value):
        return True
    if not value.isascii() and _ACCENTED_WORD.fullmatch(value):
        return True
    if any(rx.fullmatch(value) for rx in (_DOTTED_NAME, _PATH, _CONSTANT, _HIDDEN, _STATE)):
        return True
    if _CODE.search(value) or PASSWORD_HASH.match(value):
        return True
    # The name again: "auth_token": "auth_token". Under a password key it can be the password.
    plain = _ONLY_LETTERS.sub("", key).lower()
    return (plain == _ONLY_LETTERS.sub("", value).lower() and len(_WORD_BREAK.split(key)) > 1
            and not _PASSWORD_LIKE.search(key))


# ------------------------------------------------------------ strict values
# In an array, a define() or an assignment through brackets most strings are not
# secrets but names and text: validation rules ("required|min:8"), casts
# ("hashed"), translations, error codes ("invalid_auth"), routes, classes, columns.
# Numbers tell them apart. In a name a number is short and closes a word
# ("step2", "min:8"); in a secret it sits among the letters ("S3cret",
# "9f8a7b") or touches a symbol ("senha@2024").

_KIND = re.compile(r"(?i)(?:type|name|method|model|flavor|plugin)s?$")  # says which one: auth_type, token_name
_PASSWORD_END = re.compile(r"(?i)(?:password|passwd|pwd|senha|secret(?:[_-]?key)?|" + _PASS + r")$")
# WordPress salts, the only secrets with spaces that are not taken for text: 64 random characters.
_WP_SALT = re.compile(r"(?:SECURE_)?AUTH_(?:KEY|SALT)")
# Text in another language, also when JSON or JavaScript escapes it ("Contrase\u00f1a").
_NOT_ASCII = re.compile(r"[^\x00-\x7f]|\\u(?!00[0-7])")
# Never part of a secret: the scheme in "Bearer <token>" and variables ("#{ruby}", "{$php}", "$php").
_AROUND = re.compile(r"(?i)^(?:bearer|basic|token)\s+(?=\S{8,}$)|#\{[^}]*\}?|\{\$[^}]*\}?|(?<!\S)\$\w[\w>-]*$")
# URL, e-mail, date, colour, password hash ("$2y$10$..."), Crowdin marker, reversed
# domain ("org.matrix.msc3231"), or a regex with a range such as [a-z].
_OTHER_DATA = re.compile(r"^(?:\w+://|[\w.+-]+@[\w-]+\.[\w.-]+$|\d{4}-\d\d-\d\d|#[0-9A-Fa-f]{3,8}$"
                         r"|\$\w+\$|crwdns\d|(?:com|org|net|io)\.[a-z])|\[\^?\w-\w")
# A digit next to a symbol: senha@2024, Mudar1!. Left out: "%1$s" (sprintf),
# "&#241;" (HTML), "^1.0.2" (version), "?a=1&b=2" and "oauth2#token" (route).
_DIGIT_BY_SYMBOL = re.compile(r"(?<!%)\d(?:[!@$*]|#$)|[!@$*]\d|(?<!&)#\d")
# Under a password or secret key these count too: 12345678, hunter2, empresa_2024
# (four digits, or it could be a CSS class: col-md-12, text-gray-500) and the app
# password of a Google account, 16 letters shown in groups of four. But not
# "yourpasswordhere", which also has 16.
_PLAIN_PASSWORD = re.compile(r"\d+|[A-Za-z]+\d|[A-Za-z]+(?:[-_.][A-Za-z]+)*[-_.]\d{4,}"
                             r"|(?!.*(?:your|here))(?:[a-z]{16}|[a-z]{4}(?: [a-z]{4}){3})")
# Words that may carry a number.
_WORD = re.compile(r"[A-Za-z]*\d?|\d+|v?\d{1,2}[a-z]{1,5}\d?"           # step2, 64, 30days, v1beta1
                   r"|[A-Za-z]*[a-z][24][A-Z]?[a-z]{2}[A-Za-z]*"       # google2fa, OAuth2Client
                   r"|[A-Za-z]*(?i:sha\d{3}|base64|argon2i)[A-Za-z]*"  # HmacSHA256, base64, argon2id
                   r"|(?i:(?:aes|rsa|ed|x|[ehpr]s)\d{3,5})")           # aes256, ed25519, x509, RS256


def strict_secret(m: "re.Match") -> bool:
    """Keep random values and passwords that carry a number; drop names and text.

    A passphrase, or a password made only of words, is dropped on purpose: in an
    array or through brackets it cannot be told from a translation or a column name."""
    key, value = m.group("key"), m.group("secret").strip()
    if names_something_else(key) or _KIND.search(key) or is_placeholder(value) or _NOT_ASCII.search(value):
        return False
    if value.lower() == key.lower():  # an enum: Kind["a2a_token"] = "a2a_token"
        return False
    value = _AROUND.sub("", value).strip()
    if _PASSWORD_END.search(key) and _PLAIN_PASSWORD.fullmatch(value):
        return True
    if any(c.isspace() for c in value):
        return bool(_WP_SALT.fullmatch(key)) and any(c.isdigit() for c in value)
    if _OTHER_DATA.search(value):
        return False
    return bool(_DIGIT_BY_SYMBOL.search(value)) or not all(_WORD.fullmatch(part) for part in re.split(r"[\W_]+", value))


# ------------------------------------------------------------ CS-SEC-007
_NAMED_SECRET = re.compile(_KEYWORD)
# Under "pass" alone, a password without numbers: letmein. Not a label ("Password"),
# a name ("high_pass"), a placeholder ("yourpassword"), a state ("passed", "pending")
# or a type ("string").
_LOWER_WORD = re.compile(r"(?!pass|your|(?:success|failed|failure|pending|approved?|completed?"
                         r"|invalid|incorrect|required|string|number|boolean)$)[a-z]{6,}")
_PASSWORD_LIKE = re.compile(r"(?i)pass|pwd|senha")
_PASSWORD_KEY = re.compile(r"(?i)pass|pwd|senha|secret")
_STRONG_CHAR = re.compile(r"[0-9@#$%^&*_+=~|\\/<>\[\]{}]")
_AUTH_SCHEME = re.compile(r"(?i)(?:bearer|basic|token)\s+\S{8,}")
# A version is never a secret: "@tokenizer/token": "^0.3.0" in a lockfile.
_VERSION = re.compile(r"(?:[~^]|[<>]=?|=|v)?\d+(?:\.(?:\d+|[x*]))+(?:[-+][0-9A-Za-z.-]+)?")


def _quoted_key_opens_an_entry(m: "re.Match") -> bool:
    """A quoted key must start a map entry ({"k": v}, a new line, or after "," "(" "["),
    so a ternary such as `sms ? 'sms-token' : 'screen'` is not read as a key."""
    s, start = m.string, m.start("key")
    if start == 0 or s[start - 1] not in "'\"":
        return True
    i = start - 2  # walk back over the spaces: a slice per key is quadratic on a minified line
    while i >= 0 and s[i].isspace():
        i -= 1
    return i < 0 or s[i] in "{,(["


# A value that is only a variable or a bind parameter is not a secret: '$pass_new', "${TOKEN}", %s, :pw
_INTERPOLATED = re.compile(r"\$\{?\w+\}?|\{\{?[\w. ]+\}?\}|%\(\w+\)s|%s|:\w+|\?")


def _hardcoded_secret(m: "re.Match") -> bool:
    """CS-SEC-007: keep real values and passphrases; drop placeholders and UI text."""
    if m.group("index"):
        # config['password'] and config[:password]. A bare name is a variable
        # (errors[CONF_PASSWORD]) or an Angular binding ([password]="expr").
        start = m.start("key")
        return (m.group("index")[0] in "'\"" or m.string[start - 1:start] == ":") and strict_secret(m)
    value = m.group("secret").strip()
    if not value or is_placeholder(value) or _VERSION.fullmatch(value):
        return False
    if _INTERPOLATED.fullmatch(value):
        return False
    if _is_something_else(m.group("key"), value):
        return False
    if names_something_else(m.group("key")) and not _AUTH_SCHEME.fullmatch(value):  # auth_header = "Bearer 9f8a..."
        return False
    if not _quoted_key_opens_an_entry(m):
        return False
    if not _NAMED_SECRET.search(m.group("key")):  # only "pass" says that it is a secret
        return strict_secret(m) or bool(_LOWER_WORD.fullmatch(value))
    if not any(c.isspace() for c in value):
        return True
    if _AUTH_SCHEME.fullmatch(value):  # "Bearer 9f8a7b6c5d4e3f2a"
        return True
    # A value with spaces is a passphrase only under a password key, with a
    # digit or symbol, and when it does not read like a sentence: this keeps
    # "minha senha forte 2024" and drops "Senha incorreta" or "Use at least
    # 8 characters with 1 digit".
    return (bool(_PASSWORD_KEY.search(m.group("key"))) and bool(_STRONG_CHAR.search(value))
            and len(value.split()) <= 6 and value[-1] not in ".?!:;,")


# A URL that only shows the format: the port is a word, or "password" is the password of "host".
_WORD_PORT = re.compile(r"(?!\[)[^/\s:]+:[^\W\d]")
_HOST_WORD = re.compile(r"(?i)host(?:name)?(?![\w.-])")
_PASSWORD_WORD = re.compile(r"(?i)pass(?:word|wd)?|pwd?|secret")


def _url_credentials(m: "re.Match") -> bool:
    """CS-SEC-008: skip documentation URLs such as https://user:<password>@example.com, user:****@host
    or user:password@host:port."""
    if _WORD_PORT.match(m.group("host")) or _HOST_WORD.match(m.group("host")) and _PASSWORD_WORD.fullmatch(m.group("secret")):
        return False
    return not (_HIDDEN.fullmatch(m.group("secret")) or any(is_placeholder(m.group(g)) for g in ("user", "secret", "host")))


def _letters_and_digits(m: "re.Match") -> bool:
    """On labelled code, about 9 of 10 values with both are real secrets. With only letters, which is
    how words, labels and names look, it is 3 to 6 of 10."""
    value = m.group("secret")
    return any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


RULES = [
    # ------------------------------------------------------------ secrets
    _r("CS-SEC-001", "AWS access key", "HIGH", "CWE-798",
       # ASIA opens a temporary key. The word Asia opens names too (ASIAPACIFICSOUTHEAST), so it needs a digit.
       r"\b(?P<secret>AKIA[0-9A-Z]{16}|ASIA(?=[A-Z]*[0-9])[0-9A-Z]{16})\b",
       "Revoke the key and load credentials from environment/secret manager.", True, reveal=4),
    _r("CS-SEC-002", "Private key committed", "HIGH", "CWE-798",
       r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
       "Remove the key from the repo, rotate it, and store it outside version control.", True),
    _r("CS-SEC-003", "GitHub token", "HIGH", "CWE-798",
       r"\b(?P<secret>gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,})\b",
       "Revoke the token on GitHub and use CI secrets instead.", True, reveal=4),
    _r("CS-SEC-004", "Slack token", "HIGH", "CWE-798",
       r"\b(?P<secret>(?:xoxe\.)?xox[a-eoprs]-[A-Za-z0-9-]{10,})\b",
       "Revoke the token and store it in a secret manager.", True, reveal=4),
    _r("CS-SEC-005", "Google API key", "HIGH", "CWE-798",
       r"\b(?P<secret>AIza[0-9A-Za-z_\-]{35})\b",
       "Restrict/rotate the key and load it from environment variables.", True, reveal=4),
    _r("CS-SEC-006", "JSON Web Token in source", "MEDIUM", "CWE-798",
       r"\b(?P<secret>eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b",
       "Do not hardcode tokens; issue them at runtime.", True, reveal=3),
    _r("CS-SEC-007", "Hardcoded password / secret", "HIGH", "CWE-798",
       SECRET_KEY + r"(?:(?P<index>['\"]?\s*\])\s*=|['\"]?\s*[:=])"
       r"\s*(?P<q>['\"])(?P<secret>[^'\"\n]{6,1000})(?P=q)",
       "Read secrets from environment variables or a secret manager.", True,
       check=_hardcoded_secret, sure=_letters_and_digits),
    _r("CS-SEC-008", "Credentials inside URL", "MEDIUM", "CWE-798",
       # The scheme starts at a boundary and is short: an unanchored "[a-z]...*://"
       # retried at every letter made long lines quadratic.
       r"(?<![a-zA-Z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{0,30}://"
       r"(?P<user>[^/\s:@]+):(?P<secret>[^/\s:@]+)@(?P<host>[^/\s]+)",
       "Pass credentials separately from the connection string.", True,
       check=_url_credentials, sure=_letters_and_digits),
    # ------------------------------------------------------------ injection
    _r("CS-INJ-001", "eval/exec call", "HIGH", "CWE-95",
       r"(?<![\w.])(?:eval|exec)\s*\(",
       "Avoid eval/exec; use safe parsers (e.g. ast.literal_eval, json).", exts=PY | JS | CODE_EXTS, confidence="MEDIUM"),
    _r("CS-INJ-002", "OS command execution", "HIGH", "CWE-78",
       r"\bos\.(?:system|popen)\s*\(",
       "Use subprocess with an argument list and no shell.", exts=PY, confidence="MEDIUM"),
    _r("CS-INJ-003", "subprocess with shell=True", "HIGH", "CWE-78",  # codesentry:ignore
       r"shell\s*=\s*True",
       "Pass arguments as a list and drop shell=True.", exts=PY, confidence="MEDIUM"),  # codesentry:ignore
    _r("CS-INJ-004", "Runtime.exec / ProcessBuilder", "MEDIUM", "CWE-78",
       r"\bRuntime\.getRuntime\(\)\.exec\s*\(",
       "Validate input and avoid building commands from user data.", exts=JAVA, confidence="MEDIUM"),
    _r("CS-INJ-005", "SQL built by concatenation/formatting", "HIGH", "CWE-89",
       r"(?i)\b(?:select\b[^\n]{0,60}?\bfrom|insert\s+into|update\s+[\w.`\"\[\]]+\s+set|delete\s+from)\b"  # codesentry:ignore
       r"[^\n]{0,80}?(?:\+\s*[A-Za-z_$]|%s|\{\w*\}|\"\s*%|\.format\()",
       "Use parameterized queries / prepared statements.", exts=CODE_EXTS,
       check=lambda m: "prepare(" not in m.string, confidence="MEDIUM"),
    _r("CS-INJ-006", "innerHTML / document.write", "MEDIUM", "CWE-79",
       r"\.innerHTML\s*=|document\.write\s*\(",
       "Use textContent or a sanitizer to prevent XSS.", exts=JS | frozenset({".html"}), confidence="MEDIUM"),
    # ------------------------------------------------------------ deserialization
    _r("CS-DES-001", "pickle load", "HIGH", "CWE-502",
       r"\bpickle\.loads?\s*\(",
       "Never unpickle untrusted data; use JSON or a safe format.", exts=PY, confidence="MEDIUM"),
    _r("CS-DES-002", "yaml.load without SafeLoader", "MEDIUM", "CWE-502",
       r"\byaml\.load\s*\((?![^)]{0,300}Safe)",
       "Use yaml.safe_load.", exts=PY, confidence="MEDIUM"),
    # ------------------------------------------------------------ crypto / TLS
    _r("CS-CRY-001", "Weak hash (MD5/SHA-1)", "MEDIUM", "CWE-327",
       r"hashlib\.(?:md5|sha1|new\(\s*['\"](?i:md[45]|sha-?1?)['\"])(?!\w|[^\n]{0,200}usedforsecurity\s*=\s*False)"
       r"|MessageDigest\.getInstance\(\s*\"(?i:MD[245]|SHA-?1?)\"",
       "Use SHA-256+ (or bcrypt/argon2 for passwords).", exts=PY | JAVA, confidence="MEDIUM"),
    _r("CS-CRY-002", "TLS verification disabled", "HIGH", "CWE-295",
       r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true",
       "Keep certificate verification enabled.", exts=CODE_EXTS,
       check=lambda m: "jwt" not in m.string.lower()),   # jwt.decode(verify=False) is CS-JWT-001
    _r("CS-CRY-003", "Non-crypto RNG for secrets", "LOW", "CWE-338",
       r"(?i)(?:token|password|secret|key)\w{0,40}\s*=.{0,200}\brandom\.",  # bounded: linear on long lines
       "Use the secrets module / a CSPRNG.", exts=PY, confidence="MEDIUM"),
    # ------------------------------------------------------------ memory safety
    _r("CS-MEM-001", "Unsafe C function", "HIGH", "CWE-120",
       r"\b(?:gets|strcpy|sprintf|strcat)\s*\(",
       "Use bounded versions (fgets, strncpy, snprintf, strncat).", exts=C_LIKE, confidence="MEDIUM"),
    # ------------------------------------------------------------ configuration
    _r("CS-CFG-001", "Debug mode enabled", "MEDIUM", "CWE-489",
       r"(?i)\bdebug\s*[:=]\s*(?:true|1)\b",
       "Disable debug in production builds.", exts=CODE_EXTS | CONFIG_EXTS),
    _r("CS-CFG-002", "Binding to 0.0.0.0", "LOW", "CWE-668",
       r"(?<![\d.])0\.0\.0\.0(?!\.?\d|/)",  # not inside 10.0.0.0/8, 0.0.0.01 or the CIDR 0.0.0.0/0
       "Bind to localhost unless public exposure is intended.", exts=CODE_EXTS | CONFIG_EXTS, confidence="LOW"),
]

# Values that are clearly placeholders, not real secrets. How each hint is
# matched against a value is in is_placeholder().
PLACEHOLDER_HINTS = ("changeme", "your_", "your-", "example", "xxxx", "<", "${",
                     "{{", "placeholder", "dummy", "test", "todo", "password123")


# Extra rule packs. They import make_rule from this module, so they are loaded last.
from .rules_secrets_extra import SECRET_RULES  # noqa: E402
from .rules_tokens import TOKEN_RULES  # noqa: E402
from .rules_code_extra import CODE_RULES  # noqa: E402
from .rules_infra_extra import INFRA_RULES  # noqa: E402

RULES = RULES + SECRET_RULES + TOKEN_RULES + CODE_RULES + INFRA_RULES

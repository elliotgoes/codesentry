# rules_secrets_extra.py
# Extra rule pack: more token formats and hardcoded keys (CS-SEC-009 and up).

import re

from .rules_db import SECRET_KEY, make_rule as _r, is_placeholder, strict_secret, _VERSION, _INTERPOLATED

CONFIG_NET = frozenset({".config"})
PHP_RUBY = frozenset({".php", ".rb"})
# Files where values are usually written without quotes.
UNQUOTED = frozenset({".env", ".ini", ".cfg", ".cnf", ".conf", ".properties", ".toml", ".yaml", ".yml",
                      ".sh", ".dockerfile"})

# ------------------------------------------------------------ unquoted values (CS-SEC-023)
# Without quotes there is little to tell a secret from any other setting. The keyword must end the
# key or be followed by a separator, a number or a camelCase change (API_KEY_PROD, DB_PASSWORD2,
# clientSecret), so tokenizer and author do not count. "password" may be glued to what comes before
# (PGPASSWORD); the short words need a boundary, or "bypass" would count, and "pass" has to be last.
# The value cannot open with what starts a variable, a YAML tag, alias or map, a comment, an escape
# or a "<placeholder>".
_WORD_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))"
_UNQUOTED_SECRET = (
    r"(?<![A-Za-z0-9])(?P<key>[A-Za-z0-9_.-]{0,60}?(?:(?i:password|passwd|passphrase)"
    r"|" + _WORD_START + r"(?i:pwd|senha|secret(?:[_-]?key)?|token|auth|(?:api|access|private|encryption)[_-]?key))"
    r"(?:(?:[_.-]|(?<=[a-z0-9])(?=[A-Z]))[A-Za-z0-9_.-]{0,40}|\d{0,2})"
    r"|[A-Za-z0-9_.-]{0,60}?" + _WORD_START + r"(?<!(?i:by[_-]))(?i:pass)(?:[_-]?\d{1,2})?)"
    r"['\"]?\s*(?:=|:(?=\s))\s*(?P<secret>(?![$%{\[(<!&*|>@=~`#\\])[!#-&(-~]{6,1000})"
)
# Keys that describe the auth setup instead of holding a secret: token_url, auth_mode, password_file...
_DESCRIBES = re.compile(r"(?i)(?:type|mode|method|provider|scheme|ur[il]|endpoint|host|port|file|path|dir"
                        r"|header|names?|user|username|enabled?|required|ttl|timeout|expir[ey]s?|length"
                        r"|version|format|algorithm|alg|issuer|audience|realm|domain|policy|rotation|prefix"
                        r"|validity|within|seconds|minutes|hours|days|(?<![a-z])(?:age|id)"
                        r"|hash|sha\d*|public[_-]?key|namespace|class)$")
_NOT_A_SECRET = re.compile(r"(?i)true|false|yes|no|on|off|null|none|nil|enabled|disabled|required|optional"
                           r"|default|string|hidden")
_PASSWORD_LIKE = re.compile(r"(?i)pass|pwd|senha")
_DIGIT_OR_SYMBOL = re.compile(r"[0-9@#$%^&*+=~|!?]")
_UNICODE_ESCAPE = re.compile(r"\\u[0-9A-Fa-f]{4}")  # translated text in .properties files
# A value that points at the secret instead of being it: a path, a URL, a cloud resource, a call or an
# index (lookup("x"), hostvars[x], ENC[...]), a pattern (sed), a variable, a file, the name of a variable
# (DB_PASSWORD_2, env:TOKEN_1, os.environ/E2B_API_KEY).
_REFERENCE = re.compile(
    r"(?:\.{0,2}|~)/|\.\*|[A-Za-z]:\\|arn:|[A-Za-z_.]+[(\[]|.*[(\[]$|.*://|.*\$[({\w]"
    r"|.*\.(?:pem|key|crt|cer|p12|pfx|jks|txt|json|ya?ml|conf|gpg|asc)$|(?:.*[/:.])?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
# Words and short numbers: "db-credentials-2", "oauth2", "HS256", "creds_jan_2026".
_NAME = re.compile(r"(?:[A-Za-z]{1,16}\d{0,3}|\d{1,4})(?:[-_./:](?:[A-Za-z]{1,16}\d{0,3}|\d{1,4}))*")
# What is stored to check a password, not the password: $2b$10$..., {SHA}...
_PASSWORD_HASH = re.compile(r"\$(?:2[abxy]?|5|6|argon2\w*|pbkdf2\S*|scrypt|apr1|1)\$|\{(?:SSHA|SHA|MD5|bcrypt|CRYPT)\}")
_LABEL = re.compile(r"[A-Z][a-z]+")  # "password=Passwort": a form label in some language
_LINE_START = re.compile(r"\s{0,200}(?:[#;]\s{0,20})?(?:-\s{1,20})?(?:export\s{1,20})?['\"]?")
_LINE_END = re.compile(r"['\"]?(?:\s+[#;].*)?\s*$")


def _config_secret(m: "re.Match") -> bool:
    """CS-SEC-023: an unquoted value under a secret key, unless it is clearly not a secret."""
    key, value = m.group("key"), m.group("secret").rstrip(",;)")
    if _DESCRIBES.search(key) or _NOT_A_SECRET.fullmatch(value) or is_placeholder(value):
        return False
    if _VERSION.fullmatch(value) or _INTERPOLATED.fullmatch(value) or value.endswith("..."):  # "sk-ant-..."
        return False
    if _REFERENCE.match(value) or _PASSWORD_HASH.match(value):
        return False
    text = _UNICODE_ESCAPE.sub("", value)
    if len(set(text)) < 3:  # "******" is a mask
        return False
    if not _PASSWORD_LIKE.search(key):  # "admin123" is a password, but under a token key it is a name
        return not _NAME.fullmatch(value)
    if _DIGIT_OR_SYMBOL.search(text):
        return True
    # Only letters: a weak password when it is the whole line (POSTGRES_PASSWORD=postgres). In the
    # middle of a line it is prose or a command.
    return (not _LABEL.fullmatch(value) and bool(_LINE_START.fullmatch(m.string, 0, m.start()))
            and bool(_LINE_END.match(m.string, m.end())))


def _netrc_password(m: "re.Match") -> bool:
    value = m.group("secret")
    return not is_placeholder(value) and not value.startswith("$")


SECRET_RULES = [
    _r("CS-SEC-009", "Stripe live API key", "HIGH", "CWE-798",
       r"\b(?P<secret>[sr]k_live_[0-9A-Za-z]{24,})\b",
       "Roll the key in the Stripe dashboard and load it from a secret manager.", True, reveal=8),
    _r("CS-SEC-010", "SendGrid API key", "HIGH", "CWE-798",
       r"\b(?P<secret>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b",
       "Delete the key in SendGrid and create a new one outside the repo.", True, reveal=3),
    _r("CS-SEC-011", "npm access token", "HIGH", "CWE-798",
       r"\b(?P<secret>npm_[A-Za-z0-9]{36})\b",
       "Revoke the token on npmjs.com and use CI secrets.", True, reveal=4),
    _r("CS-SEC-012", "GitLab personal access token", "HIGH", "CWE-798",
       r"\b(?P<secret>glpat-[A-Za-z0-9_-]{20,})",
       "Revoke the token in GitLab and use CI variables.", True, reveal=6),
    _r("CS-SEC-013", "Slack incoming webhook URL", "HIGH", "CWE-798",
       r"(?P<secret>https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})",
       "Rotate the webhook in Slack; anyone with the URL can post to the channel.", True),
    _r("CS-SEC-014", "Discord webhook URL", "MEDIUM", "CWE-798",
       r"(?P<secret>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{50,})",
       "Delete and recreate the webhook; keep the URL out of source control.", True),
    _r("CS-SEC-015", "Telegram bot token", "HIGH", "CWE-798",
       r"\b(?P<secret>\d{8,10}:AA[0-9A-Za-z_-]{33})\b",
       "Revoke the token with @BotFather and load the new one from the environment.", True),
    _r("CS-SEC-016", "Google OAuth client secret", "HIGH", "CWE-798",
       r"\b(?P<secret>GOCSPX-[A-Za-z0-9_-]{28})",
       "Reset the client secret in Google Cloud Console.", True, reveal=6),
    _r("CS-SEC-017", "Azure storage account key", "HIGH", "CWE-798",
       r"AccountKey=(?P<secret>[A-Za-z0-9+/]{60,}={0,2})",
       "Regenerate the key and use managed identities or Key Vault.", True),
    _r("CS-SEC-018", "AI provider API key", "HIGH", "CWE-798",
       r"\b(?P<secret>sk-ant-[A-Za-z0-9_-]{40,}|sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|hf_[A-Za-z0-9]{34})\b",
       "Revoke the key at the provider and load it from an environment variable.", True, reveal=3),
    _r("CS-SEC-019", "Shopify / DigitalOcean token", "HIGH", "CWE-798",
       r"\b(?P<secret>shp(?:at|ca|pa)_[a-f0-9]{32}|dop_v1_[a-f0-9]{64})\b",
       "Revoke the token and store its replacement in a secret manager.", True, reveal=4),
    _r("CS-SEC-020", "PGP private key block", "HIGH", "CWE-798",
       r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
       "Remove the key from the repo, revoke it and generate a new one.", True),
    _r("CS-SEC-021", "Hardcoded HTTP Basic credentials", "MEDIUM", "CWE-798",
       r"(?i)Authorization[\"']?\s*[:=,]\s*[\"']Basic\s+(?P<secret>[A-Za-z0-9+/]{12,}={0,2})[\"']",
       "Build the header at runtime from credentials kept in a secret manager.", True),
    _r("CS-SEC-022", "Hardcoded ASP.NET machineKey", "HIGH", "CWE-798",
       r"<machineKey\s[^>]*(?:validationKey|decryptionKey)\s*=\s*[\"'](?P<secret>[0-9A-Fa-f]{32,})[\"']",
       "Generate keys per environment and keep them out of source; a leaked key allows forged ViewState.",
       True, exts=CONFIG_NET | frozenset({".aspx"})),
    # CS-SEC-007 needs quotes around the value, and these files mostly have none: DB_PASSWORD=... in
    # .env, password: ... in YAML, db.password=... in .properties, ENV in a Dockerfile. A commented-out
    # line still counts: the secret is still in the file.
    _r("CS-SEC-023", "Hardcoded secret in a config file", "HIGH", "CWE-798",
       _UNQUOTED_SECRET,
       "Keep real values out of committed config files; load them from the environment or a secret manager.",
       True, exts=UNQUOTED, check=_config_secret),
    # 'password' => 'x', :password => "x" and define('DB_PASSWORD', 'x'). The
    # ":" and "=" forms belong to CS-SEC-007.
    _r("CS-SEC-024", "Hardcoded secret in a PHP array, define() or Ruby hash", "HIGH", "CWE-798",
       r"(?P<define>(?i:\bdefine)\s*\(\s*['\"])?" + SECRET_KEY + r"(?(define)['\"]\s*,|['\"]?\s*=>)"
       r"\s*(?P<q>['\"])(?P<secret>[^'\"\n]{6,1000})(?P=q)",
       "Change the exposed value and read it from the environment (env(), getenv(), ENV.fetch) or a secret manager.",
       True, exts=PHP_RUBY, check=strict_secret),
    _r("CS-SEC-025", "Password in a .netrc file", "HIGH", "CWE-798",
       r"(?i)\bpassword\s+(?P<secret>\S{6,1000})",
       "Remove the file from the repo, change the password and keep .netrc in the home folder only.",
       True, exts=frozenset({".netrc"}), check=_netrc_password),
]

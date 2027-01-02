# rules_secrets_extra.py
# Extra rule pack: more token formats and hardcoded keys (CS-SEC-009 and up).

import re

from .rules_db import (DOTTED_NAME, SECRET_KEY, PASSWORD_HASH, make_rule as _r, is_placeholder, names_something_else,
                       strict_secret, _INTERPOLATED, _PASSWORD_LIKE, _VERSION)

CONFIG_NET = frozenset({".config"})
PHP_RUBY = frozenset({".php", ".rb"})
# Files where values are usually written without quotes. "" is a file without extension.
UNQUOTED = frozenset({".env", ".ini", ".cfg", ".cnf", ".conf", ".properties", ".toml", ".yaml", ".yml",
                      ".sh", ".bat", ".cmd", ".dockerfile", "",
                      ".example", ".sample", ".dist", ".template", ".tmpl", ".tpl", ".j2"})

# ------------------------------------------------------------ unquoted values (CS-SEC-023)
# Without quotes there is little to tell a secret from any other setting. The keyword must end the
# key or be followed by a separator, a number or a camelCase change (API_KEY_PROD, DB_PASSWORD2,
# clientSecret), so tokenizer and author do not count. "password" may be glued to what comes before
# (PGPASSWORD); the short words need a boundary, or "bypass" would count, and "pass" has to be last.
# "checksum/secret" is a hash in Kubernetes files. The value cannot open with what starts a variable,
# a YAML tag, alias or map, a comment, an escape or a "<placeholder>", nor end with what closes a list
# or a sentence. The bounded repeats, and a key that is read only from its start, keep the scan linear.
_WORD_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))"
_UNQUOTED_SECRET = (
    r"(?<![A-Za-z0-9_.-])(?<!checksum/)(?P<key>[A-Za-z0-9_.-]{0,100}?(?:(?i:password|passwd|passphrase)"
    r"|" + _WORD_START + r"(?i:pwd|senha|secret(?:[_-]?key)?|token|auth|(?:api|access|private|encryption)[_-]?key))"
    r"(?:(?:[_.-]|(?<=[a-z0-9])(?=[A-Z]))[A-Za-z0-9_.-]{0,40}|\d{0,2})"
    r"|[A-Za-z0-9_.-]{0,100}?" + _WORD_START + r"(?<!(?i:by[_-]))(?i:pass)(?:[_-]?\d{1,2})?)"
    r"['\"]?\s{0,80}(?P<sep>=|:(?=\s))\s{0,80}"
    r"(?P<secret>(?![$%{\[(<!&*|>=~`#\\])[!#-&(-~\u00C0-\u024F]{6,1000}(?<![,;)\]}`]))"
)
# More keys that do not hold the secret itself: update_password, root_password_sha2, tokenendpoint, signing.publickey.
_DESCRIBES = re.compile(r"(?i)^update_?pass|(?:type|mode|method|mechanism|provider|scheme|ur[il]|endpoint|host|port|file|path|name"
                        r"|enabled?|required|timeout|lifetime|expires_?at|changed|encoding|sha\d*|public[_-]?key|(?<![a-z])id)$")
_NOT_A_SECRET = re.compile(r"(?i)true|false|yes|no|on|off|null|none|nil|enabled|disabled|required|optional"
                           r"|default|string|hidden|always|never|prompt")
# What is written instead of the secret:
_REFERENCE = re.compile(
    r"@?(?:\.{0,2}|~)/|@(?:[A-Za-z_]+|[A-Z0-9_]+|\w+@)$|[A-Za-z]:\\|.*://"                  # a path, a template, a URL
    r"|.*(?<!\$)\$[({\w]|.*(?:<%|\{\{|#\{|\{\w+$)|\.{3}"                                    # a variable, but not pa$$word
    r"|(?:arn|env|exec|file|ssm|urn|vault):|[a-z]+:/|(?:id|type|src|source|target)=|--[a-z]"  # a cloud or vault entry, an option
    r"|[A-Za-z_.]+[(\[]|[A-Za-z]\w*(?:\.\w+)*\((?:%|[\w.]+[.,=)])|[A-Za-z]+(?:_\w+)+\[|.*[(\[]$"  # a call, an index
    r"|(?:" + DOTTED_NAME + r")(?::\w+)?$|item\.\w+$"                                         # a dotted name, a loop variable
    r"|\.\*|(?i:true|false)\W|\d{4}-\d\d-\d\d(?:T|$)|v?\d+(?:\.\d+)+\("                       # a pattern (sed), a date, a version
    r"|Ag[A-D][A-Za-z0-9+/]{200}|__encrypt__"                                              # encrypted to be committed: SealedSecret, netmiko
    r"|.*\.(?:pem|key|crt|cer|p12|pfx|jks|txt|md|json|ya?ml|conf|gpg|asc|php|html?|aspx?|jsp|tmpl|tpl|ftl|vm)(?:\?.*)?$"
    r"|(?:.*[/:.])?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+(?:,?\\n)?$")                                # DB_PASSWORD_2, os.environ/E2B_API_KEY
_ESCAPED = re.compile(r"\\u[0-9A-Fa-f]{4}|&#?\w{1,8};")  # text in .properties files: "\u5BC6", "Contrase&ntilde;a"
_DIGIT_OR_SYMBOL = re.compile(r"[0-9@#$%^&*+=~|!?]")
# Words and short numbers: "db-credentials-2", "oauth2", "HS256", "creds_jan_2026", "jwt,cert", "ClientSecretJwt".
_NAME_PART = r"(?:k8s|e2e|\d?[A-Za-z]{1,16}\d{0,3}|[a-z]{0,16}(?:[A-Z][a-z]{2,15}){1,6}|\d{1,4})"
_NAME = re.compile(_NAME_PART + r"(?:[-_./:,]+" + _NAME_PART + ")*")
_LABEL = re.compile(r"[A-Z][a-z]+(?:-[A-Za-z][a-z]+)*:?")  # "password=Passwort", "Palavra-passe": a form label
_CALLED_SECRET = re.compile(r"(?i).*[-_:](?:secret|token|key)")  # "client-secret", "my_token": a name for it
_ENDS_IN_SECRET = re.compile(r"(?i)(?:secret|token|key)(?:[_-]?(?:\d{1,2}|prod(?:uction)?|staging|dev|live))?$")
_LINE_START = re.compile(r"\s{0,200}(?:[#;]+\s{0,20})?(?:-\s{1,20})?(?:(?:export|ENV|ARG|set|-e|--env)\s{1,20})?['\"]?")
_LINE_END = re.compile(r"['\"]?\s*(?:(?:\\|[#;].*)\s*)?$")


def _config_secret(m: "re.Match") -> bool:
    """CS-SEC-023: an unquoted value under a secret key, unless it is clearly not a secret."""
    key, value = m.group("key"), m.group("secret")
    if names_something_else(key) or _DESCRIBES.search(key):
        return False
    if _NOT_A_SECRET.fullmatch(value) or is_placeholder(value):
        return False
    if _VERSION.fullmatch(value) or _INTERPOLATED.fullmatch(value) or value.endswith("..."):  # "sk-ant-..."
        return False
    if _REFERENCE.match(value) or PASSWORD_HASH.match(value):
        return False
    text = _ESCAPED.sub("", value)
    if len(set(text)) < 3:  # "******" is a mask
        return False
    password = _PASSWORD_LIKE.search(key)
    if not text.isascii() and not (password and _DIGIT_OR_SYMBOL.search(text)):  # text in another language
        return False
    if _DIGIT_OR_SYMBOL.search(text) if password else not _NAME.fullmatch(value):
        return True
    # What is left is a word: a weak password (POSTGRES_PASSWORD=postgres), the name of a secret
    # ("secret: registry-login"), a label or prose. It counts when it is all that the line says, and
    # under a token key only where the value is written itself: an environment variable or "key = value".
    if _LABEL.fullmatch(value) or not (_LINE_START.fullmatch(m.string, 0, m.start()) and _LINE_END.match(m.string, m.end())):
        return False
    return bool(password) or (bool(_ENDS_IN_SECRET.search(key)) and (key.isupper() or m.group("sep") == "=")
                              and not value.isdigit() and not _CALLED_SECRET.fullmatch(value))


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
       r"(?P<secret>https://hooks\.slack\.com/(?:services|workflows|triggers)/[TE][A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9/]{20,})",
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
       r"\b(?P<secret>shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}|do[opr]_v1_[a-f0-9]{64})\b",
       "Revoke the token and store its replacement in a secret manager.", True, reveal=4),
    _r("CS-SEC-020", "PGP private key block", "HIGH", "CWE-798",
       r"-----BEGIN PGP PRIVATE KEY BLOCK-----",
       "Remove the key from the repo, revoke it and generate a new one.", True),
    _r("CS-SEC-021", "Hardcoded HTTP Basic credentials", "MEDIUM", "CWE-798",
       r"(?i)Authorization[\"']?\s*[:=,]\s*[\"']Basic\s+(?P<secret>[A-Za-z0-9+/]{12,}={0,2})[\"']",
       "Build the header at runtime from credentials kept in a secret manager.", True),
    _r("CS-SEC-022", "Hardcoded ASP.NET machineKey", "HIGH", "CWE-798",
       r"<machineKey\s[^>]{0,1000}(?:validationKey|decryptionKey)\s*=\s*[\"'](?P<secret>[0-9A-Fa-f]{32,})[\"']",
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

# rules_secrets_extra.py
# Extra rule pack: more token formats and hardcoded keys (CS-SEC-009 and up).

import re

from .rules_db import make_rule as _r, is_placeholder, _VERSION

CONFIG_NET = frozenset({".config"})
# Files where values are normally written without quotes.
UNQUOTED = frozenset({".env", ".ini", ".cfg", ".cnf", ".conf", ".properties", ".yml", ".yaml",
                      ".sh", ".dockerfile"})

# ------------------------------------------------------------ unquoted values (CS-SEC-023)
# Without quotes there is little to tell a secret from any other setting, so
# both sides are strict. The key must END in the keyword, give or take a number
# or an environment (DB_PASSWORD, clientSecret, API_KEY_PROD): that leaves out
# password_file, token_ttl, secretName. "password" may be glued to what comes
# before (PGPASSWORD); short words need a boundary, or "bypass" would count.
# The value cannot open with what starts a variable, a YAML tag, alias or map,
# a comment or a "<placeholder>".
_UNQUOTED_SECRET = (
    r"(?<![A-Za-z0-9])(?P<key>_auth|[A-Za-z0-9_.-]{0,60}?(?:(?i:password|passwd|passphrase)"
    r"|(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?=[A-Z]))"
    r"(?i:pass|pwd|senha|token|secret(?:[_-]?key(?:[_-]?base)?)?|(?:api|access|private|encryption)[_-]?key))"
    r"(?i:[_-]?(?:\d{1,2}|prod(?:uction)?|staging|dev|live))?)"
    r"['\"]?\s*(?:=|:(?=\s))\s*(?P<secret>(?![$%{\[(<!&*|>@=~`#])[!#-&(-~]{6,1000})"
)
_PASSWORD_LIKE = re.compile(r"(?i)pass|pwd|senha")
_DIGIT_OR_SYMBOL = re.compile(r"[0-9@#$%^&*+=~|!?]")
_UNICODE_ESCAPE = re.compile(r"\\u[0-9A-Fa-f]{4}")  # translated text in .properties files
# A value that points at the secret instead of being it: a path, a URL, a cloud
# resource, a call or an index (lookup("x"), hostvars[x], ENC[...]), a file, the
# name of a variable (DB_PASSWORD_2, env:TOKEN_1, os.environ/E2B_API_KEY).
_REFERENCE = re.compile(
    r"(?:\.{0,2}|~)/|[A-Za-z]:\\|arn:|[A-Za-z_.]+[(\[]|.*[(\[]$|.*://"
    r"|.*\.(?:pem|key|crt|cer|p12|pfx|jks|txt|json|ya?ml|conf|gpg|asc)$|(?:.*[/:.])?[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$")
# Words and short numbers: "db-credentials-2", "oauth2", "HS256", "creds_jan_2026".
_NAME = re.compile(r"(?:[A-Za-z]+\d{0,3}|\d{1,4})(?:[-_./:](?:[A-Za-z]+\d{0,3}|\d{1,4}))*")


def _unquoted_secret(m: "re.Match") -> bool:
    """CS-SEC-023: keep values that look like a secret. One made only of letters
    is dropped: "password: required" and "password=Passwort" read the same."""
    value = m.group("secret").rstrip(",;)")
    if is_placeholder(value) or _VERSION.fullmatch(value) or _REFERENCE.match(value):
        return False
    text = _UNICODE_ESCAPE.sub("", value)
    if not _DIGIT_OR_SYMBOL.search(text) or len(set(text)) < 3:  # "******" is a mask
        return False
    # "admin123" is a password, but under a token key it is the name of something.
    return bool(_PASSWORD_LIKE.search(m.group("key"))) or not _NAME.fullmatch(value)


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
    _r("CS-SEC-023", "Hardcoded secret in a config file (no quotes)", "HIGH", "CWE-798",
       _UNQUOTED_SECRET,
       "Keep the value out of the repo (git-ignored .env, CI secret, secret manager) and rotate it if it was pushed.",
       True, exts=UNQUOTED, check=_unquoted_secret),
    _r("CS-SEC-024", "Password in a .netrc file", "HIGH", "CWE-798",
       r"(?i)\bpassword\s+(?P<secret>\S{6,1000})",
       "Remove the file from the repo, change the password and keep .netrc in the home folder only.",
       True, exts=frozenset({".netrc"}), check=_netrc_password),
]

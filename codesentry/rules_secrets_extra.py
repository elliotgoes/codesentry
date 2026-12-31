# rules_secrets_extra.py
# Extra rule pack: more token formats and hardcoded keys (CS-SEC-009 and up).

import re

from .rules_db import SECRET_KEY, is_placeholder, make_rule as _r

CONFIG_NET = frozenset({".config"})
PHP_RUBY = frozenset({".php", ".rb"})


# ------------------------------------------------------------ CS-SEC-023
# After "=>" most strings are not secrets but names and text: validation rules
# ("required|min:8"), casts ("hashed"), translations, routes, classes, columns.
# Numbers tell them apart. In a name a number is short and closes a word
# ("step2", "min:8"); in a secret it sits among the letters ("S3cret",
# "9f8a7b") or touches a symbol ("senha@2024").

_AUTHOR = re.compile(r"(?i)author(?!i[sz]ation)")  # begins like "auth" but names a person
_PASSWORD_END = re.compile(r"(?i)(?:password|passwd|pwd|senha)$")
# WordPress salts, the only secrets with spaces that are not taken for text: 64 random characters.
_WP_SALT = re.compile(r"(?:SECURE_)?AUTH_(?:KEY|SALT)")
# Never part of a secret: the scheme in "Bearer <token>" and variables ("#{ruby}", "{$php}", "$php").
_AROUND = re.compile(r"(?i)^(?:bearer|basic|token)\s+(?=\S{8,}$)|#\{[^}]*\}?|\{\$[^}]*\}?|(?<!\S)\$\w[\w>-]*$")
# URL, e-mail, date, colour, password hash ("$2y$10$..."), Crowdin marker, or a regex with a range such as [a-z].
_OTHER_DATA = re.compile(r"^(?:\w+://|[\w.+-]+@[\w-]+\.[\w.-]+$|\d{4}-\d\d-\d\d|#[0-9A-Fa-f]{3,8}$"
                         r"|\$\w+\$|crwdns\d)|\[\^?\w-\w")
# A digit next to a symbol: senha@2024, Mudar1!. Left out: "%1$s" (sprintf),
# "&#241;" (HTML), "^1.0.2" (version), "?a=1&b=2" and "oauth2#token" (route).
_DIGIT_BY_SYMBOL = re.compile(r"(?<!%)\d(?:[!@$*]|#$)|[!@$*]\d|(?<!&)#\d")
# Under a password key these are passwords too: 12345678, hunter2, empresa_2024
# (four digits, or it could be a CSS class: col-md-12, text-gray-500).
_PLAIN_PASSWORD = re.compile(r"\d+|[A-Za-z]+\d|[A-Za-z]+(?:[-_.][A-Za-z]+)*[-_.]\d{4,}")
# Words that may carry a number.
_WORD = re.compile(r"[A-Za-z]*\d?|\d+|v?\d{1,2}[a-z]{1,5}\d?"           # step2, 64, 30days, v1beta1
                   r"|[A-Za-z]*[a-z][24][A-Z]?[a-z]{2}[A-Za-z]*"       # google2fa, OAuth2Client
                   r"|[A-Za-z]*(?i:sha\d{3}|base64|argon2i)[A-Za-z]*"  # HmacSHA256, base64, argon2id
                   r"|(?i:(?:aes|rsa|ed|x|[ehpr]s)\d{3,5})")           # aes256, ed25519, x509, RS256


def _secret_in_array(m: "re.Match") -> bool:
    """CS-SEC-023: keep random values and passwords that carry a number; drop names and text.

    A passphrase, or a password made only of words, is dropped on purpose: after
    "=>" it cannot be told from a translation or a column name."""
    key, value = m.group("key"), m.group("secret").strip()
    if _AUTHOR.search(key) or is_placeholder(value) or not value.isascii():  # not ASCII: a translation
        return False
    value = _AROUND.sub("", value).strip()
    if any(c.isspace() for c in value):
        return bool(_WP_SALT.fullmatch(key)) and any(c.isdigit() for c in value)
    if _OTHER_DATA.search(value):
        return False
    if _DIGIT_BY_SYMBOL.search(value) or (_PASSWORD_END.search(key) and _PLAIN_PASSWORD.fullmatch(value)):
        return True
    return not all(_WORD.fullmatch(part) for part in re.split(r"[\W_]+", value))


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
    # 'password' => 'x', :password => "x" and define('DB_PASSWORD', 'x'). The
    # ":" and "=" forms belong to CS-SEC-007.
    _r("CS-SEC-023", "Hardcoded secret in a PHP array, define() or Ruby hash", "HIGH", "CWE-798",
       r"(?P<define>(?i:\bdefine)\s*\(\s*['\"])?" + SECRET_KEY + r"(?(define)['\"]\s*,|['\"]?\s*=>)"
       r"\s*(?P<q>['\"])(?P<secret>[^'\"\n]{6,1000})(?P=q)",
       "Change the exposed value and read it from the environment (env(), getenv(), ENV.fetch) or a secret manager.",
       True, exts=PHP_RUBY, check=_secret_in_array),
]

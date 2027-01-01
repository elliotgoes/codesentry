# test_php_ruby_secrets.py
# CS-SEC-023: secrets in PHP arrays, define() calls and Ruby hash rockets.
# Every secret here is invented. The harmless lines follow real code: Laravel,
# Symfony, WordPress, Snipe-IT, BookStack, Zen Cart, Braintree, Rails gems.

import time

import pytest

from codesentry.cli_main import main
from codesentry.scan_engine import scan_file

RULE = "CS-SEC-023"
SECRET = "Sup3rS3cretPw99"
WP_SALT = "k7#Wq 2(pT}m9|Xv<4&Zs^Lr8*Yd+f5_Gn;B1~Hc]Jt aE=0u{Qz3@Ki%V6x$R/w"


def _found(tmp_path, name, line):
    f = tmp_path / name
    f.write_text(line + "\n", encoding="utf-8")
    return [x for x in scan_file(str(f)) if x.rule_id == RULE]


# ------------------------------------------------------------ what it reports

@pytest.mark.parametrize("name,line", [
    ("a.php", "define('DB_PASSWORD', '%s');"),
    ("a.php", "return ['password' => '%s'];"),
    ("a.php", 'define( "SMTP_PASSWORD", "%s" );'),
    ("a.php", "DEFINE('API_KEY','%s', true);"),
    ("a.php", "$db = connect(array('user' => 'root', 'db_password'   =>   '%s'));"),
    ("a.php", "'Authorization' => 'Bearer %s',"),
    ("a.php", "// 'clientSecret' => '%s',"),  # a secret in a comment is still leaked
    ("a.php", "define('DB_PASS', '%s');"),
    ("a.php", "return ['user' => 'root', 'pass' => '%s'];"),
    ("a.rb", ':password => "%s"'),
    ("a.rb", ":smtp_pass => '%s'"),
    ("a.rb", "connect(:user => 'root', 'api_key' => '%s')"),
])
def test_php_and_ruby_forms_are_reported_and_masked(tmp_path, name, line):
    [hit] = _found(tmp_path, name, line % SECRET)
    assert "****" in hit.snippet and SECRET not in hit.snippet


def test_the_secret_never_shows_in_a_report(tmp_path, capsys):
    f = tmp_path / "config.php"
    f.write_text("<?php\ndefine('DB_PASSWORD', '%s');\nreturn ['password' => '%s'];\n" % (SECRET, SECRET))
    assert [x.line for x in scan_file(str(f))] == [2, 3]
    for fmt in ("text", "json", "sarif", "html"):
        main([str(f), "-f", fmt])
        out = capsys.readouterr().out
        assert RULE in out and SECRET not in out, fmt


@pytest.mark.parametrize("value", [
    "9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c",
    "kJ8vQ2xWnR5tYp3zLm7b",
    "dGhpc2lzYW5pbnZlbnRlZGtleTEyMzQ1Njc4OTA=",
    "3f2b8c1e-7d4a-4e9b-a1c6-5d8e9f0a2b3c",
    "Mudar@123",
    "Mudar#10",
    "Mudar1!",
    "Mudar1#",
    "p@ssw0rd",
    "senha123",
    "hunter2",
    "empresa_2024",
    "12345678",
])
def test_random_values_and_common_passwords_are_reported(tmp_path, value):
    assert len(_found(tmp_path, "a.php", f"'password' => '{value}',")) == 1


def test_plain_passwords_are_reported_under_pass_and_secret_too(tmp_path):
    for line in ("'pass' => 'hunter2',", "define('DB_PASS', '12345678');", "'secret_key' => '12345678',",
                 "'smtp_pass' => 'qwzxkvbnmlpoiuyt',", "'password' => 'qwzx kvbn mlpo iuyt',"):
        assert len(_found(tmp_path, "a.php", line)) == 1, line


def test_words_with_a_longer_number_are_reported_under_any_key(tmp_path):
    for value in ("shared123", "users2024", "Fix12345"):  # not the algorithms ed25519, rs256 and x509
        assert len(_found(tmp_path, "a.php", f"'api_token' => '{value}',")) == 1, value


def test_wordpress_salts_are_reported_even_with_spaces(tmp_path):
    for name in ("AUTH_KEY", "SECURE_AUTH_KEY", "AUTH_SALT", "SECURE_AUTH_SALT"):
        [hit] = _found(tmp_path, "wp-config.php", f"define('{name}',  '{WP_SALT}');")
        assert WP_SALT[:9] not in hit.snippet and WP_SALT[-9:] not in hit.snippet
    # the same characters in a sentence are a hint, not a salt
    assert _found(tmp_path, "lang.php", "define('LAN_AUTH_KEY', 'Use 1 symbol: ! @ # $ % & * + = ?');") == []


# ------------------------------------------------------------ what it leaves alone

@pytest.mark.parametrize("line", [
    # validation rules and casts
    "'password' => 'required|string|min:8',",
    "'current_password' => 'required|min:12|max:255',",
    "'password' => 'required|regex:/^(?=.*[a-z])(?=.*[0-9!@#$%]).{8,}$/',",
    "'password' => 'hashed',",
    "'secret_array' => 'encrypted:array',",
    # translations
    "'password' => 'The password is incorrect.',",
    "'password_hint' => 'Use 8 characters, 1 number and 1 symbol (!@#$%&*+=?)',",
    "'password_hint' => '8文字以上で入力してください',",
    "define('LAN_PASSWORD', 'Contrase&#241;a');",
    "'lock_passwords' => 'crwdns5974:0crwdne5974:0',",
    "'pass' => 'Mot de passe',",
    "define('CHECKSUMS_PASS', 'All 12 files verified.');",
    "'password' => \"Contrase\\u00f1a2b\",",
    # read from somewhere else
    "'password' => env('DB_PASSWORD'),",
    "'password' => env('DB_PASSWORD', ''),",
    "define('DB_PASSWORD', getenv('DB_PASSWORD'));",
    "'secret' => '%env(APP_SECRET)%',",
    "'Authorization' => \"Bearer {$this->token2b}\",",
    "'Authorization' => 'Bearer ' . $token,",
    "'Authorization' => \"Bearer $this->oauth1Token\",",
    "'secret' => \"$s3Secret\",",
    "'token_url' => '%1$s/oauth/%2$s',",
    # placeholders
    "define('DB_PASSWORD', 'password_here');",
    "define('AUTH_KEY', 'put your unique phrase here');",
    "'token' => '<your-token>',",
    "'api_key' => '********',",
    "'db_password' => 'changeme123',",
    # names that carry a number
    "'auth_mode' => 'oauth2',",
    "'otp_secret_column' => 'google2fa_secret',",
    "'token_type' => 'OAuth2AccessToken',",
    "'auth_algo' => 'SHA256withRSA',",
    "'auth_key_type' => 'ssh-ed25519',",
    "'token_encoding' => 'base64',",
    "define('PASSWORD_ARGON2I', 'argon2i');",
    "'token' => 'credit_card_1',",
    "'token_ttl' => '30days',",
    "'password' => 'col-md-12',",
    "'password' => 'text-gray-500',",
    "'password' => 'sha256',",
    "'token_color' => '#1f2937',",
    "'token_label' => 'Token #1',",
    "'secretmanager' => 'v1beta1',",
    "'token_requestor_id' => '45310020105',",
    "'id-kp-serverAuth' => '1.3.6.1.5.5.7.3.1',",
    "'requests_auth' => '\\WpOrg\\Requests\\Auth',",
    "'tymon/jwt-auth' => '^1.0.2',",
    # kinds, and a name equal to its key
    "'auth_type' => 'v3applicationcredential',",
    "'token_method' => 'auth123',",
    "'a2a_token_failed' => 'a2a_token_failed',",
    "'token_event' => 'org.matrix.msc3231.token',",
    "'auth_bypass' => 'level2',",
    # a user name, an address, a date, the hash Laravel's UserFactory ships
    "'author' => 'b4rt1k99',",
    "'token_url' => 'https://login.empresa.com.br/9f8a7b6c5d4e/oauth2/token',",
    "'auth_url' => 'index.php?step=2&mode=login',",
    "'auth_user' => 'maria2@empresa.com.br',",
    "'lastAuthenticatedAt' => '2020-06-01T00:00:00+00:00',",
    "'password' => '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi',",
])
def test_php_text_names_and_rules_are_not_secrets(tmp_path, line):
    assert _found(tmp_path, "a.php", line) == []


@pytest.mark.parametrize("line", [
    ':password => ENV["DB_PASSWORD"]',
    ':password => "#{prefix}#{rand1(9)}"',
    "'Authorization' => \"Basic #{Base64.strict_encode64(\"#{user}:#{key}\")}\"",
    "get '/my/password' => 'my#password'",
    "post '/oauth/token' => 'oauth2#token'",
    ":AuthProtocol => 'SHA256',",
])
def test_ruby_references_and_routes_are_not_secrets(tmp_path, line):
    assert _found(tmp_path, "a.rb", line) == []


def test_only_php_and_ruby_files_are_checked(tmp_path):
    for name in ("a.js", "a.py", "a.md", "a.erb"):
        assert _found(tmp_path, name, "'password' => '%s'" % SECRET) == [], name


# ------------------------------------------------------------ speed

def test_long_php_lines_scan_in_linear_time(tmp_path):
    lines = ["define(" * 15_000, "'token' => " * 9_000, "define('token" + " " * 100_000,
             "'password' => '%s', " % ("a" * 450 + "2" + "b" * 450 + "3") * 110,
             "'password' => '%s', " % ("a@" + "b." * 450 + "!") * 110,
             "'password' => '%s', " % ("a-" * 450 + "!") * 110]
    f = tmp_path / "min.php"
    f.write_text("\n".join(lines) + "\n")
    start = time.perf_counter()
    scan_file(str(f), max_file_bytes=0)
    assert time.perf_counter() - start < 5

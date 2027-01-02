# test_false_positives.py
# Things CodeSentry used to flag by mistake (found scanning a real training repo).

import pytest

from codesentry.scan_engine import scan_file


def _ids(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return [f.rule_id for f in scan_file(str(p))]


def test_commented_out_code_is_not_flagged(tmp_path):
    assert _ids(tmp_path, "a.js", '//eval("page" + id + " = 1");\n') == []
    assert _ids(tmp_path, "b.py", "# x = eval(s)\n") == []
    assert _ids(tmp_path, "c.js", "/* x = eval(s) */\n") == []


def test_secret_in_a_comment_is_still_flagged(tmp_path):
    assert "CS-SEC-007" in _ids(tmp_path, "a.py", '# password = "Zx9!hunter2hunter2"\n')


def test_variable_as_password_value_is_not_a_secret(tmp_path):
    for value in ("$pass_new", "${DB_PASSWORD}", "{{ password }}", "%s", ":pw"):
        assert "CS-SEC-007" not in _ids(tmp_path, "a.php", f"password = '{value}'\n"), value
    assert "CS-SEC-007" in _ids(tmp_path, "b.php", "password = 'Zx9!hunter2hunter2'\n")


def test_prepared_statement_is_not_sql_concatenation(tmp_path):
    line = "$d = $db->prepare( 'UPDATE users SET n = (n + 1) WHERE user = (:user) LIMIT 1;' );\n"
    assert _ids(tmp_path, "a.php", line) == []


def test_ui_text_with_update_is_not_sql(tmp_path):
    line = "cell.innerHTML = '<input type=\"button\" value=\"Update\" onclick=\"f(' + u['id'] + ')\" />';\n"
    assert "CS-INJ-005" not in _ids(tmp_path, "a.js", line)


def test_real_sql_concatenation_is_still_flagged(tmp_path):
    assert "CS-INJ-005" in _ids(tmp_path, "a.py", 'q = "SELECT * FROM t WHERE id = " + uid\n')
    assert "CS-INJ-016" in _ids(tmp_path, "b.js", "db.query(`SELECT * FROM t WHERE id = ${id}`)\n")


def test_jwt_verify_false_is_not_a_tls_finding_and_commented_debug_is_ignored(tmp_path):
    from codesentry.scan_engine import scan
    f = tmp_path / "a.py"
    f.write_text("decoded = jwt.decode(token, verify = False)\n"
                 "# app.run(debug = True, host = '0.0.0.0')\n"
                 "requests.get(url, verify=False)\n")
    ids = [x.rule_id for x in scan([str(f)])]
    assert "CS-JWT-001" in ids
    assert ids.count("CS-CRY-002") == 1            # only the requests call
    assert "CS-CFG-001" not in ids and "CS-CFG-002" not in ids


def test_double_dash_is_a_comment_only_in_sql_and_lua(tmp_path):
    # A continued shell command puts the flag on a line of its own, starting with "--".
    sh = "kube-apiserver \\\n  --anonymous-auth=true \\\n  --v=2\n"
    assert "CS-K8S-005" in _ids(tmp_path, "start.sh", sh)
    assert _ids(tmp_path, "a.lua", "-- x = eval(s)\n") == []


@pytest.mark.parametrize("line", [
    # the key talks about a secret, or only begins like one
    "token_url = 'login/oauth2'", "passwordHash: 'b67352fde8582b12f068c10fd9d29f9f'", "AUTH_MODE = 'saml-redirect'",
    "basic_auth_user = 'elastic'", "labelPassword: 'Type it again'", "tokenizer = 'standard'", "author_login = 'maria2'",
    # code between the quotes
    "password = 'checkValue(x)'", '"password": "$t(lockRoomPassword):"', "token = '#{fetch_token}'",
    "html = '<b>password: ' + pw + '</b>'", 'sb.append("password: ").append("x")', 'auth = "bearer {github_token}"',
    # names, paths and the key itself
    "password = 'form.password.label'", "token_x = '/run/secrets/token'", "token = 'WECHAT_TOKEN'",
    '"auth_token": "auth_token"',
    # the hash of a password, and a value already hidden
    "password = '$2b$10$N9qo8uLOickgx2ZMRZoMye'", "password = '{SHA}5en6G6MezRroT3XKqkdPOmY'",
    "password = '***hidden***'", "secret = '[REDACTED]'",
    # text in another language
    "password: '\u043f\u0430\u0440\u043e\u043b\u044c'", "password: '\u5bc6\u7801\u9519\u8bef'", "password: 'contrase\u00f1a'",
    "password = 'Password:'",
])
def test_what_is_not_the_secret_itself(tmp_path, line):
    assert "CS-SEC-007" not in _ids(tmp_path, "a.js", line + "\n")


@pytest.mark.parametrize("line", [
    "auth_header = 'Bearer 9f8a7b6c5d4e3f2a1b0c'",                      # the scheme says what the value is
    "SECRET_KEY = '!vwm^sd$9#=ebollrn--dd3_x8-b=aj!c@lp8x)ha8r()^51^f'",  # what Django makes: r() is no call
    "password = 'p@ss(word)'", "password = 'H7{\u201cQj1n28=;P'", "db_password = 'password'",
    "password = 'admin.2024'", "password = 'correct-horse-battery'", "token = 'v1.9f8a7b6c5d4e'",
    "secret = 'Changed_On_Friday_7'", "authorization_token = '9f8a7b6c5d4e'",
])
def test_secrets_that_look_a_bit_like_the_ones_above_are_still_found(tmp_path, line):
    assert "CS-SEC-007" in _ids(tmp_path, "a.js", line + "\n")


def test_state_or_type_is_not_a_secret(tmp_path):
    assert _ids(tmp_path, "main.tf", 'http_tokens = "required"\n') == []                 # what AWS recommends
    assert _ids(tmp_path, "api.json", '{"access_token": "string", "password": "Required"}\n') == []
    assert _ids(tmp_path, "t.py", 'token = "invalid"\n') == []
    assert _ids(tmp_path, "t.py", 'password = "stringray"\n') == ["CS-SEC-007"]           # only the whole word


@pytest.mark.parametrize("hidden", ["****", "***", "xxx", "-redacted-", "[REDACTED]", "{password}", "..."])
def test_password_already_hidden_in_a_url_is_not_a_secret(tmp_path, hidden):
    assert _ids(tmp_path, "a.py", f"DSN = 'postgres://admin:{hidden}@db.internal/app'\n") == []
    assert _ids(tmp_path, "b.py", "DSN = 'postgres://admin:x-redPanda7@db.internal/app'\n") == ["CS-SEC-008"]


@pytest.mark.parametrize("url", [
    "https://user:password@host:port", "postgres://user:secret@host/db", "mysql://root:pass@hostname:3306/app",
    "https://usu\u00e1rio:senha@servidor:porta", "http://u:p4ssw0rd@proxy:PORT",
])
def test_a_url_that_only_shows_the_format_is_not_a_credential(tmp_path, url):
    assert _ids(tmp_path, "a.yml", f"# {url}\n") == []


@pytest.mark.parametrize("url", [
    "postgres://app:hunter22@db:5432/x", "postgres://app:password@db.internal/x", "postgres://app:hunter22@host:5432/x",
    "http://app:hunter22@[2001:db8::1]:5432/x", "amqp://app:secret@host.docker.internal/x", "nats://app:hunter22@host2:4222",
])
def test_a_url_with_a_real_host_still_is(tmp_path, url):
    assert _ids(tmp_path, "a.yml", f"url: {url}\n") == ["CS-SEC-008"]

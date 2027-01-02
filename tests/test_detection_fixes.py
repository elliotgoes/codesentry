# test_detection_fixes.py
# Regression tests for missed secrets, masking, excludes, skipped files and
# ignore markers. Every secret in this file is invented.

import io
import json
import os
import sys
import time

import pytest

from codesentry.cli_main import main
from codesentry.scan_engine import mask, scan, scan_file

SECRET = "Xk9#mQ2!pL"
SEC = "CS-SEC-007"


def _write(tmp_path, name, content):
    f = tmp_path / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(content, encoding="utf-8")
    return str(f)


def _found(tmp_path, name, content, rule=None):
    return [f for f in scan_file(_write(tmp_path, name, content))
            if rule is None or f.rule_id == rule]


# ------------------------------------------------------------ keys never seen

def test_quoted_keys_are_detected(tmp_path):
    assert len(_found(tmp_path, "a.json", '{"password": "%s"}\n' % SECRET, SEC)) == 1
    assert len(_found(tmp_path, "b.py", 'cfg = {"api_key": "%s"}\n' % SECRET, SEC)) == 1
    assert len(_found(tmp_path, "c.py", "headers = {'x-api-key': '%s'}\n" % SECRET, SEC)) == 1


def test_quoted_keys_need_a_map_entry_and_a_value_that_is_not_a_version(tmp_path):
    # a multi-line JSON entry is still a key
    assert len(_found(tmp_path, "a.json", '{\n  "client_secret": "%s",\n  "x": 1\n}\n' % SECRET, SEC)) == 1
    # dependency names in package.json / lockfiles
    assert _found(tmp_path, "package.json", '{"@tokenizer/token": "^0.3.0", "js-tokens": "~4.0.0"}\n', SEC) == []
    # a ternary between two strings is not a key and a value
    assert _found(tmp_path, "b.ts", "const mode = sms ? 'sms-token' : 'screen-signature';\n", SEC) == []


def test_prefixed_and_camel_case_keys_are_detected(tmp_path):
    for i, line in enumerate([
        'DB_PASSWORD = "%s"\n',
        'client_secret = "%s"\n',
        'const clientSecret = "%s";\n',
        'self._password = "%s"\n',
        'export GITHUB_TOKEN="%s"\n',
    ]):
        assert len(_found(tmp_path, f"k{i}.ts", line % SECRET, SEC)) == 1, line


# ------------------------------------------------------------ keys in brackets

def test_assignment_through_brackets_is_detected_and_masked(tmp_path):
    for i, (ext, line) in enumerate([
        ("php", "$config['db_password'] = '%s';\n"),
        ("php", "$db['default']['password'] = '%s';\n"),
        ("php", "$cfg[ 'db_pass' ]='%s';\n"),
        ("py", 'os.environ["DB_PASSWORD"] = "%s"\n'),
        ("rb", 'config[:password] = "%s"\n'),
        ("rb", 'config[ :password ] = "%s"\n'),
        ("rb", "ENV['API_TOKEN'] = '%s'\n"),
        ("js", "process.env['API_TOKEN'] = '%s';\n"),
        ("cs", 'settings["Smtp.Password"] = "%s";\n'),
    ]):
        [hit] = _found(tmp_path, f"k{i}.{ext}", line % SECRET, SEC)
        assert "****" in hit.snippet and SECRET not in hit.snippet, line


def test_brackets_take_passwords_that_carry_a_number(tmp_path):
    for i, line in enumerate([
        "$config['password'] = 'hunter2';\n",
        "app.config['SECRET_KEY'] = '123456790'\n",       # Flask tutorials
        "headers['Authorization'] = 'Bearer 9f8a7b6c5d4e3f2a1b0c';\n",
        "$config['smtp_pass'] = 'qwzxkvbnmlpoiuyt';\n",  # the 16 letters of a Google app password
    ]):
        assert len(_found(tmp_path, f"n{i}.php", line, SEC)) == 1, line


def test_text_and_names_in_brackets_are_not_secrets(tmp_path):
    for i, line in enumerate([
        # translations
        "$_['entry_password'] = 'Password';\n",
        "$string['password'] = 'Your password';\n",
        "$lang['password'] = 'Mot de passe';\n",
        "$lang['pass'] = 'Contraseña2';\n",
        'lang["password"] = "Contrase\\u00f1a";\n',
        "$lang['password_hint'] = 'Use 8 characters, 1 number and 1 symbol (!@#$%)';\n",
        # error codes, rules, kinds and enums
        'errors["password"] = "invalid_auth"\n',
        "$rules['password'] = 'required|min:8';\n",
        'config["auth_type"] = "oauth-m2m"\n',
        'kind: Literal["a2a_token_failed"] = "a2a_token_failed"\n',
        'AuthType["RegistrationToken"] = "org.matrix.msc3231.login.registration_token";\n',
        # read from somewhere else
        'config["password"] = os.environ["DB_PASSWORD"]\n',
        'headers["Authorization"] = "Bearer #{token2b}"\n',
        # placeholders
        "$config['password'] = 'yourpasswordhere';\n",
        "$config['password'] = 'your pass goes here';\n",
        # a variable as the index, an Angular binding, a ternary
        'seen[token] = "user1234"\n',
        "$seen[ $token ] = 'user1234';\n",
        '<app-login [password]="form.pa55word"></app-login>\n',
        "const mode = sms ? codes['sms-token'] : '%s';\n" % SECRET,
    ]):
        assert _found(tmp_path, f"t{i}.php", line, SEC) == [], line


# ------------------------------------------------------------ the word "pass"

def test_pass_is_a_key_when_it_is_a_whole_word(tmp_path):
    for i, line in enumerate([
        "createTransport({ auth: { user: 'me', pass: '%s' } });\n",
        '{"pass": "%s"}\n',
        'DB_PASS = "%s"\n',
        "$db_pass = '%s';\n",
        "const smtpPass = '%s';\n",
    ]):
        [hit] = _found(tmp_path, f"p{i}.js", line % SECRET, SEC)
        assert "****" in hit.snippet and SECRET not in hit.snippet, line


def test_words_that_only_contain_pass_are_not_keys(tmp_path):
    for word in ("bypass", "byPass", "by_pass", "by-pass", "passed", "passive", "passport", "compass",
                 "trespass", "pass_rate", "passRate", "pass-through", "PASS_COUNT"):
        content = ("{ '%s': '%s' }\n$x['%s'] = '%s';\n['%s' => '%s'];\ndefine('%s', '%s');\n"
                   % ((word, SECRET) * 4))
        assert _found(tmp_path, "w.php", content) == [], word


def test_pass_needs_a_password_and_not_a_label_or_a_result(tmp_path):
    for i, value in enumerate(["letmein", "hunter2", "qwzx kvbn mlpo iuyt"]):
        assert len(_found(tmp_path, f"a{i}.js", "pass: '%s',\n" % value, SEC)) == 1, value
    for i, line in enumerate([
        "typePass: 'Password',\n",
        "typePass: 'Contraseña2',\n",
        '{"pass": "\\u041f\\u0430\\u0440\\u043e\\u043b\\u044c"}\n',
        "{ pass: 'success', fail: 'danger' }\n",
        "statuses = {'safe': 'pending', 'pass': 'pending'}\n",
        "const PASS = 'passed';\n",
        "HIGH_PASS = 'high_pass'\n",
        "pass: 'yourpassword',\n",
        "pass: 'string',\n",
        "proxy_pass: 'http://127.0.0.1:8080/v1a2b3c',\n",
        "pass: '#{pass}',\n",
    ]):
        assert _found(tmp_path, f"b{i}.js", line, SEC) == [], line
    # a key that another word already names keeps taking any value
    assert len(_found(tmp_path, "c.js", "AUTH_PASS = 'MySecretValue'\n", SEC)) == 1


# ------------------------------------------------------------ every match

def test_every_match_on_a_line_is_reported_with_its_column(tmp_path):
    line = 'cfg = {password: "%s", token: "Zr7$wN4@vB"}\n' % SECRET
    found = _found(tmp_path, "a.js", line, SEC)
    assert [f.column for f in found] == [line.index("password") + 1, line.index("token") + 1]


# ------------------------------------------------------------ passphrases

def test_passphrases_are_detected_but_ui_text_is_not(tmp_path):
    assert len(_found(tmp_path, "a.py", "senha = 'minha senha forte 2024'\n", SEC)) == 1
    assert len(_found(tmp_path, "b.py", 'auth_header = "Bearer 9f8a7b6c5d4e3f2a1b0c"\n', SEC)) == 1
    for i, text in enumerate([
        'const m = { password: "Senha incorreta" };\n',
        'secret_hint = "Do not share this!"\n',
        'secret_question = "What was your first car in 1999?"\n',
        'password_rule = "Use at least 8 characters with 1 digit and 1 symbol"\n',
    ]):
        assert _found(tmp_path, f"t{i}.ts", text, SEC) == [], text


# ------------------------------------------------------------ placeholders

def test_placeholder_hints_look_at_the_value_as_whole_words(tmp_path):
    assert len(_found(tmp_path, "a.py", 'password = "Contest#2024"\n', SEC)) == 1
    assert len(_found(tmp_path, "b.py", 'secret = "Latest-Build-9x"\n', SEC)) == 1
    # a hint in the key name does not hide the value
    assert len(_found(tmp_path, "c.py", 'token_example_field = "%s"\n' % SECRET, SEC)) == 1
    for i, value in enumerate(["changeme123", "<your-password>", "${DB_PASS}", "test-secret-value",
                               "your_api_key_here", "xxxxxxxx", "{{ db_pass }}"]):
        assert _found(tmp_path, f"p{i}.py", 'password = "%s"\n' % value, SEC) == [], value


def test_url_credentials_placeholders(tmp_path):
    rule = "CS-SEC-008"
    assert len(_found(tmp_path, "a.py", 'DSN = "postgres://admin:Contest2024@db.internal/app"\n', rule)) == 1
    assert _found(tmp_path, "b.py", 'DSN = "https://user:<password>@example.com/x"\n', rule) == []


# ------------------------------------------------------------ 0.0.0.0

def test_bind_all_needs_the_whole_address(tmp_path):
    rule = "CS-CFG-002"
    assert _found(tmp_path, "a.py", 'ALLOWED = "10.0.0.0/8"\n', rule) == []
    assert _found(tmp_path, "b.py", 'X = "100.0.0.0"\n', rule) == []
    for i, line in enumerate(['HOST = "0.0.0.0"\n', 'bind = "0.0.0.0:8080"\n', 'print("listens on 0.0.0.0.")\n']):
        assert len(_found(tmp_path, f"c{i}.py", line, rule)) == 1, line


# ------------------------------------------------------------ excludes

def test_exclude_globs_are_relative_to_the_scanned_folder(tmp_path, monkeypatch):
    for name in ("tests/t.py", "sub/deep/d.py", "keep.py"):
        _write(tmp_path, name, "x = eval(s)\n")
    monkeypatch.chdir(tmp_path)

    def left(*globs):
        return sorted(os.path.relpath(f.file).replace(os.sep, "/") for f in scan(["."], globs))

    assert left("tests/*") == ["keep.py", "sub/deep/d.py"]
    assert left("./tests/*") == ["keep.py", "sub/deep/d.py"]
    assert left("sub/**") == ["keep.py", "tests/t.py"]
    assert left("**/deep/*") == ["keep.py", "tests/t.py"]
    assert left("tests") == ["keep.py", "sub/deep/d.py"]        # a folder name still works
    assert left("keep.py") == ["sub/deep/d.py", "tests/t.py"]    # a file name still works
    assert len(scan([str(tmp_path)], ["tests/*", "sub/**"])) == 1  # and with an absolute path


# ------------------------------------------------------------ skipped files

def test_large_files_are_reported_as_skipped(tmp_path, capsys):
    big = _write(tmp_path, "big.py", 'password = "%s"\n' % SECRET + "#" * 1_100_000 + "\n")
    skipped = []
    assert scan([big], skipped=skipped) == []
    assert [s.file for s in skipped] == [big]
    assert "larger than" in skipped[0].reason

    assert main([big, "-f", "sarif"]) == 0
    out = capsys.readouterr()
    assert "skipped" in out.err and "big.py" in out.err
    note = json.loads(out.out)["runs"][0]["invocations"][0]["toolExecutionNotifications"][0]
    assert note["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("big.py")

    assert main([big, "--max-file-size", "0"]) == 1  # 0 = no limit: the secret is found


# ------------------------------------------------------------ ignore markers

def test_ignore_markers_must_be_a_word_in_a_comment(tmp_path):
    assert len(_found(tmp_path, "a.py", 'api_key = "%s"  # docs: nosecurity.md\n' % SECRET)) == 1
    assert len(_found(tmp_path, "b.py", 'token = "nosecure-%s"\n' % SECRET)) == 1
    assert _found(tmp_path, "c.py", "x = eval(s)  # nosec\n") == []
    assert _found(tmp_path, "d.js", "x = eval(s); // codesentry:ignore\n") == []
    assert _found(tmp_path, "e.yaml", "bind: 0.0.0.0  # nosec\n") == []


def test_ignore_markers_can_name_the_rules(tmp_path):
    line = 'x = eval(s); password = "%s"  # codesentry:ignore[CS-SEC-007]\n' % SECRET
    assert [f.rule_id for f in _found(tmp_path, "a.py", line)] == ["CS-INJ-001"]
    line = 'x = eval(s); password = "%s"  # nosec[CS-INJ-001, CS-SEC-007]\n' % SECRET
    assert _found(tmp_path, "b.py", line) == []


# ------------------------------------------------------------ long lines

def test_long_minified_lines_scan_in_linear_time(tmp_path):
    # Each line used to take seconds (100k chars) to minutes (1M): unanchored or
    # unbounded repeats were retried at every position of the line.
    lines = ["a" * 100_000, "token_" * 16_000, "aB3-_" * 20_000, "#" * 100_000, 'a:"x' * 25_000,
             "pass_" * 20_000, "pass']" * 16_000, "pass'] = " * 11_000, "password" + " " * 100_000,
             "password']" + " " * 100_000, "password'] =" + " " * 100_000,
             '"password":"abcdef1",' * 40_000, "$c['pass']='abcdef1';" * 40_000]
    p = _write(tmp_path, "min.py", "\n".join(lines) + "\n")
    start = time.perf_counter()
    scan_file(p, max_file_bytes=0)
    assert time.perf_counter() - start < 5


# ------------------------------------------------------------ masking

def test_only_the_secret_is_masked_and_it_never_shows(tmp_path, capsys):
    p = _write(tmp_path, "a.py", 'password = "%s"\n' % SECRET)
    [finding] = [f for f in scan([p]) if f.rule_id == SEC]
    assert finding.snippet == 'password = "****"'
    for fmt in ("text", "json", "sarif"):
        main([p, "-f", fmt])
        assert SECRET[-3:] not in capsys.readouterr().out, fmt
    assert mask("hunter2") == "****"
    assert mask("AKIAIOSFODNN7EXAMPLE", reveal=4) == "AKIA****"


def test_report_to_a_pipe_in_another_encoding_comes_out_whole(tmp_path, monkeypatch):
    # On Windows a pipe or a redirect uses the console code page (cp1252), not UTF-8.
    emoji = chr(0x2705)
    (tmp_path / "a.py").write_text(f'x = eval("{emoji}")\n', encoding="utf-8")
    raw = io.BytesIO()
    pipe = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", pipe)
    code = main([str(tmp_path)])
    pipe.flush()
    out = raw.getvalue().decode("utf-8")
    assert code == 1 and "CS-INJ-001" in out and emoji in out


@pytest.mark.skipif(sys.platform != "linux", reason="other systems do not allow this file name")
@pytest.mark.parametrize("fmt", ["text", "json", "html", "sarif"])
def test_report_with_a_file_name_that_is_not_utf8(tmp_path, monkeypatch, fmt):
    """It stopped with UnicodeEncodeError, and the exit code was 1, the same as "findings found"."""
    with open(os.fsencode(tmp_path) + b"/caf\xe9 #1.py", "w") as fh:
        fh.write("x = eval(a)\n")
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="utf-8"))
    codes = main([str(tmp_path), "-f", fmt]), main([str(tmp_path), "-f", fmt, "-o", str(tmp_path / "report")])
    sys.stdout.flush()
    name = "caf%E9%20%231.py" if fmt == "sarif" else r"caf\udce9 #1.py"
    for report in (raw.getvalue(), (tmp_path / "report").read_bytes()):
        assert name in report.decode("utf-8")
    assert codes == (1, 1)

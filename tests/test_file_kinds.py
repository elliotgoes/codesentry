# test_file_kinds.py
# Which files are opened, and which rules apply to each: dumps, state, templates,
# files without extension, and the same language under another extension.
import pytest

from codesentry.scan_engine import file_kind, scan, scan_file

SECRET = "Xk9mQ2pLw8Zt"


@pytest.mark.parametrize("name,line", [
    ("dump.sql", "INSERT INTO conf VALUES (1); -- password: '%s'"),
    ("terraform.tfstate", '            "password": "%s",'),
    ("main.tf.json", '{"password": "%s"}'),
    ("app.example", 'password = "%s"'),
    ("config.yml.example", "  password: %s"),
    ("app.conf.j2", "password=%s"),
    ("wp-config.php.bak", "define('DB_PASSWORD', '%s');"),
    ("Makefile", "\tPGPASSWORD=%s psql"),
    ("deploy", "export DB_PASSWORD=%s"),
    (".bashrc", "export DB_PASSWORD=%s"),
    ("backup.cmd", "mysqldump -u root --password=%s app"),
    ("build.gradle", '    password = "%s"'),
    ("Main.scala", 'val password = "%s"'),
    ("notes.rst", 'password = "%s"'),
    ("README.markdown", 'password = "%s"'),
])
def test_secret_is_found_and_masked(tmp_path, name, line):
    (tmp_path / name).write_text("first\n" + line % SECRET + "\n", encoding="utf-8")
    [hit] = scan([str(tmp_path)])
    assert hit.line == 2 and hit.rule_id.startswith("CS-SEC") and SECRET not in hit.snippet


@pytest.mark.parametrize("name", ["Main.scala", "Makefile", "dump.sql", "page.rst", "x.example", "a.ipynb"])
def test_only_secret_rules_apply_where_there_are_no_others(tmp_path, name):
    (tmp_path / name).write_text("eval(x); os.system(y); md5(z)\nhost = 0.0.0.0\ndebug = true\n")
    assert scan([str(tmp_path)]) == []


def test_same_language_under_another_extension():
    for name, kind in (("next.config.mjs", ".js"), ("a.cjs", ".js"), ("a.mts", ".ts"), ("x.bats", ".sh"),
                       ("run.PYW", ".py"), ("index.phtml", ".php"), ("Card.astro", ".svelte"), ("a.markdown", ".md"), ("a.htm", ".html"),
                       ("settings.py.dist", ".py"), ("docker-compose.yml.old", ".yml"),
                       ("Dockerfile.j2", ".dockerfile"), ("notes.old", ".old"), ("tool.example", ".example"),
                       ("v1.2.sample", ".sample"), ("id_rsa.bak", ".key")):
        assert file_kind(name) == kind, name


def test_code_rules_reach_es_modules(tmp_path):
    (tmp_path / "a.mjs").write_text("eval(input)\n")
    assert [f.rule_id for f in scan([str(tmp_path)])] == ["CS-INJ-001"]


def test_programs_without_extension_are_left_alone_and_not_reported_as_skipped(tmp_path):
    (tmp_path / "server").write_bytes(b"\x7fELF\0\0" + b"password = 'Xk9mQ2pLw8Zt'\n" * 50)
    skipped = []
    assert scan([str(tmp_path)], max_file_bytes=100, skipped=skipped) == [] and skipped == []
    (tmp_path / "server").write_text("password = 'Xk9mQ2pLw8Zt'\n" * 50)        # text: too large, so it is said
    assert scan([str(tmp_path)], max_file_bytes=100, skipped=skipped) == [] and len(skipped) == 1


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be", "utf-8", "utf-8-sig"])
def test_dumps_saved_on_windows_are_read(tmp_path, encoding):
    text = "-- senha de produ\u00e7\u00e3o\r\npassword = 'Xk9mQ2pLw8Zt'\r\n"
    bom = b"\xfe\xff" if encoding == "utf-16-be" else b""
    (tmp_path / "dump.sql").write_bytes(bom + text.encode(encoding))
    [hit] = scan_file(str(tmp_path / "dump.sql"))
    assert (hit.line, hit.snippet) == (2, "password = '****'")


@pytest.mark.parametrize("folder", [".pytest_cache/v/cache", ".mypy_cache/3.12", ".ruff_cache/0.9", ".hypothesis", ".nox/tests", ".svn"])
def test_caches_that_quote_the_code_are_not_scanned(tmp_path, folder):
    """Running pytest and then codesentry used to bring the parameters of the tests as findings."""
    (tmp_path / folder).mkdir(parents=True)
    (tmp_path / folder / "nodeids").write_text("\"tests/test_a.py::test_b[password = 'Xk9mQ2pLw8Zt']\"\n")
    assert scan([str(tmp_path)]) == []
    (tmp_path / "nodeids").write_text("\"tests/test_a.py::test_b[password = 'Xk9mQ2pLw8Zt']\"\n")
    assert len(scan([str(tmp_path)])) == 1

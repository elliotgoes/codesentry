# test_deps_check.py
import json

import pytest

from codesentry import deps_check, scan_engine
from codesentry.cli_main import main
from codesentry.menu_ui import run_menu


def _fake_osv(monkeypatch, vulns_by_name):
    """Pretend to be OSV.dev: vulns_by_name maps package name -> list of vuln ids."""
    def post(url, payload):
        return {"results": [{"vulns": [{"id": i} for i in vulns_by_name.get(q["package"]["name"], [])]}
                            for q in payload["queries"]]}

    def get(url):
        vid = url.rsplit("/", 1)[1]
        return {"id": vid, "summary": "Bad thing", "database_specific": {"severity": "HIGH", "cwe_ids": ["CWE-79"]},
                "affected": [{"package": {"ecosystem": "PyPI", "name": "flask"},
                              "ranges": [{"events": [{"introduced": "0"}, {"fixed": "2.2.5"}]}]}]}
    monkeypatch.setattr(deps_check, "_post", post)
    monkeypatch.setattr(deps_check, "_get", get)


@pytest.fixture
def project(tmp_path):
    (tmp_path / "requirements.txt").write_text(
        "# deps\nflask==2.0.1  # web\nrequests[socks]==2.31.0 ; python_version>'3'\nnumpy>=1.0\n-r other.txt\n")
    (tmp_path / "package.json").write_text(json.dumps(
        {"dependencies": {"lodash": "^4.17.15", "left-pad": "*", "mylib": "git+https://x/y.git"},
         "devDependencies": {"mocha": "~8.0.0"}}, indent=2))
    return tmp_path


def test_reads_only_pinned_and_numeric_versions(project):
    deps = deps_check.read_deps(deps_check.find_manifests([str(project)]))
    got = {(d.ecosystem, d.name, d.version) for d in deps}
    assert got == {("PyPI", "flask", "2.0.1"), ("PyPI", "requests", "2.31.0"),
                   ("npm", "lodash", "4.17.15"), ("npm", "mocha", "8.0.0")}


def test_reports_vulnerable_dependency_with_fix(project, monkeypatch):
    _fake_osv(monkeypatch, {"flask": ["GHSA-aaaa"]})
    findings = deps_check.check_deps(deps_check.find_manifests([str(project)]))
    assert len(findings) == 1
    f = findings[0]
    assert (f.rule_id, f.severity, f.cwe, f.line) == ("GHSA-aaaa", "HIGH", "CWE-79", 2)
    assert f.file.endswith("requirements.txt") and "2.2.5" in f.fix and "flask 2.0.1" in f.snippet


def test_min_severity_filters(project, monkeypatch):
    _fake_osv(monkeypatch, {"flask": ["GHSA-aaaa"]})
    monkeypatch.setattr(deps_check, "_get", lambda url: {"id": "X", "database_specific": {"severity": "LOW"}})
    assert deps_check.check_deps(deps_check.find_manifests([str(project)]), "HIGH") == []


def test_network_failure_raises_deps_error(project, monkeypatch):
    def boom(*a):
        raise OSError("offline")
    monkeypatch.setattr(deps_check, "_post", boom)
    with pytest.raises(deps_check.DepsError):
        deps_check.check_deps(deps_check.find_manifests([str(project)]))


def test_no_manifests_means_no_network(tmp_path, monkeypatch):
    monkeypatch.setattr(deps_check, "_post", lambda *a: pytest.fail("no request expected"))
    assert deps_check.check_deps([]) == []


def test_cli_deps_flag(project, monkeypatch, capsys):
    _fake_osv(monkeypatch, {"flask": ["GHSA-aaaa"]})
    assert main([str(project), "--deps"]) == 1
    assert "GHSA-aaaa" in capsys.readouterr().out
    assert main([str(project)]) == 0          # off by default: nothing sent


def test_cli_deps_offline_warns_but_still_scans(project, monkeypatch, capsys):
    monkeypatch.setattr(deps_check, "_post", lambda *a: (_ for _ in ()).throw(OSError("offline")))
    assert main([str(project), "--deps"]) == 0
    assert "dependency check failed" in capsys.readouterr().err


def _feed(answers):
    it = iter(answers)
    return lambda prompt="": next(it)


def test_menu_asks_about_deps_only_when_manifests_exist(project, tmp_path, monkeypatch):
    _fake_osv(monkeypatch, {"flask": ["GHSA-aaaa"]})
    lines = []
    run_menu(_feed(["1", str(project), "", "b", "7"]), lines.append)   # Enter = yes
    assert any("GHSA-aaaa" in l for l in lines)
    empty = tmp_path / "empty"
    empty.mkdir()
    run_menu(_feed(["1", str(empty), "b", "7"]), lambda s: None)
    monkeypatch.setattr(deps_check, "_post", lambda *a: pytest.fail("said no: nothing may be sent"))
    run_menu(_feed(["1", str(project), "n", "b", "7"]), lambda s: None)   # no extra prompt, would StopIteration


def test_same_flaw_with_two_ids_is_reported_once_and_git_ranges_are_not_versions(project, monkeypatch):
    _fake_osv(monkeypatch, {"flask": ["PYSEC-1", "GHSA-aaaa", "GHSA-other"]})

    def get(url):
        vid = url.rsplit("/", 1)[1]
        aliases = {"PYSEC-1": ["CVE-1"], "GHSA-aaaa": ["CVE-1"], "GHSA-other": ["CVE-2"]}[vid]
        return {"id": vid, "aliases": aliases, "summary": "s", "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"ecosystem": "PyPI", "name": "flask"}, "ranges": [
                    {"type": "GIT", "events": [{"fixed": "deadbeef"}]},
                    {"type": "ECOSYSTEM", "events": [{"fixed": "2.2.5"}]}]}]}
    monkeypatch.setattr(deps_check, "_get", get)
    findings = deps_check.check_deps(deps_check.find_manifests([str(project)]))
    assert sorted(f.rule_id for f in findings) == ["GHSA-aaaa", "GHSA-other"]
    assert all("2.2.5" in f.fix and "deadbeef" not in f.fix for f in findings)


def test_ssl_context_falls_back_to_system_ca_file(monkeypatch, tmp_path):
    import ssl
    calls = []

    class Fake:
        def cert_store_stats(self):
            return {"x509_ca": 0}

        def load_verify_locations(self, cafile=None):
            calls.append(cafile)

    bundle = tmp_path / "cert.pem"
    bundle.write_text("x")
    monkeypatch.setattr(ssl, "create_default_context", lambda: Fake())
    monkeypatch.setattr(deps_check, "_CA_FILES", (str(tmp_path / "missing.pem"), str(bundle)))
    assert isinstance(deps_check._ssl_context(), Fake)
    assert calls == [str(bundle)]


def test_ssl_context_keeps_default_when_it_has_certificates(monkeypatch):
    import ssl

    class Fake:
        def cert_store_stats(self):
            return {"x509_ca": 10}

        def load_verify_locations(self, cafile=None):
            raise AssertionError("should not be called")

    monkeypatch.setattr(ssl, "create_default_context", lambda: Fake())
    assert isinstance(deps_check._ssl_context(), Fake)


@pytest.fixture
def locked(tmp_path):
    """A project with package-lock.json v3: the installed version, a transitive package twice."""
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "^4.0.0"}}, indent=2))
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app", "dependencies": {"express": "^4.0.0"}},
        "node_modules/express": {"version": "4.17.1"},
        "node_modules/qs": {"version": "6.5.2"},
        "node_modules/body-parser/node_modules/qs": {"version": "6.5.2"},
        "node_modules/local-lib": {"link": True},
    }}, indent=2))
    return tmp_path


def test_lock_file_gives_installed_and_transitive_versions(locked):
    deps = deps_check.read_deps(deps_check.find_manifests([str(locked)]))
    assert {(d.name, d.version) for d in deps} == {("express", "4.17.1"), ("qs", "6.5.2")}
    assert all(d.file.endswith("package-lock.json") for d in deps)     # the package.json range is not read


def test_lock_finding_points_at_the_package_line(locked, monkeypatch):
    _fake_osv(monkeypatch, {"qs": ["GHSA-qs"]})
    monkeypatch.setattr(deps_check, "_get", lambda url: {"id": "GHSA-qs", "summary": "s",
                        "database_specific": {"severity": "HIGH"}, "affected": []})
    [f] = deps_check.check_deps(deps_check.find_manifests([str(locked)]))
    lines = (locked / "package-lock.json").read_text().splitlines()
    assert f.file.endswith("package-lock.json") and '"node_modules/qs"' in lines[f.line - 1]


def test_lock_file_version_1(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {
        "a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}, indent=2))
    deps = deps_check.read_deps([str(tmp_path / "package-lock.json")])
    assert {(d.name, d.version) for d in deps} == {("a", "1.0.0"), ("b", "2.0.0")}


def test_specs_that_cannot_be_checked_are_listed(project, monkeypatch, capsys):
    unchecked = []
    deps_check.read_deps(deps_check.find_manifests([str(project)]), unchecked)
    assert sorted(unchecked) == ["left-pad *", "mylib git+https://x/y.git"]
    _fake_osv(monkeypatch, {})
    main([str(project), "--deps"])
    assert "2 dependencies not checked" in capsys.readouterr().err


def test_queries_go_in_batches(tmp_path, monkeypatch):
    (tmp_path / "requirements.txt").write_text("".join(f"pkg{i}==1.0.{i}\n" for i in range(5)))
    sizes = []
    monkeypatch.setattr(deps_check, "OSV_BATCH_SIZE", 2)
    monkeypatch.setattr(deps_check, "_post", lambda url, p: sizes.append(len(p["queries"])) or
                        {"results": [{} for _ in p["queries"]]})
    assert deps_check.check_deps([str(tmp_path / "requirements.txt")]) == []
    assert sizes == [2, 2, 1]


def test_fix_comes_from_the_range_that_contains_the_version():
    vuln = {"affected": [{"package": {"ecosystem": "npm", "name": "lib"}, "ranges": [{"type": "SEMVER", "events": [
        {"introduced": "0"}, {"fixed": "1.5.0"}, {"introduced": "2.0.0"}, {"fixed": "2.3.0"}]}]}]}
    fixed = lambda v: deps_check._fixed_version(vuln, deps_check.Dep("lib", v, "npm", "x", 1))  # noqa: E731
    assert (fixed("2.1.0"), fixed("1.2.0")) == ("2.3.0", "1.5.0")
    key = deps_check._version_key
    assert key("1.10.0") > key("1.9.9") and key("2.0.0-rc.1") < key("2.0.0") and key("1.2") == key("1.2.0")


def test_package_json_line_is_the_dependency_not_a_script(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps(
        {"scripts": {"minimist": "node x.js"}, "dependencies": {"minimist": "1.2.0"}}, indent=2))
    [d] = deps_check.read_deps([str(tmp_path / "package.json")])
    lines = (tmp_path / "package.json").read_text().splitlines()
    assert '"minimist": "1.2.0"' in lines[d.line - 1]


YARN_1 = '''# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1


"@acme/core@^7.0.0", "@acme/core@^7.12.13":
  version "7.12.13"
  resolved "https://registry.yarnpkg.com/@acme/core/-/core-7.12.13.tgz#0a1b"
  dependencies:
    lodash "^4.17.0"
    version "9.9.9"

lodash@^4.17.0, lodash@^4.17.15:
  version "4.17.20"
  resolved "https://registry.yarnpkg.com/lodash/-/lodash-4.17.20.tgz#0a1b"

"here@link:../here":
  version "0.0.0"
  uid ""

"mine@file:../mine":
  version "1.0.0"

"old-lodash@npm:lodash@4.17.15":
  version "4.17.15"

"semver@^5.0.0 || ^6.0.0":
  version "6.3.0-beta.1"
'''
YARN_4 = '''# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"@acme/core@npm:^7.0.0, @acme/core@npm:^7.12.13":
  version: 7.12.13
  resolution: "@acme/core@npm:7.12.13"
  dependencies:
    lodash: "npm:^4.17.0"
    version: "npm:9.9.9"
  languageName: node
  linkType: hard

"app@*, app@workspace:packages/app":
  version: 0.0.0-use.local
  resolution: "app@workspace:packages/app"
  linkType: soft

"lodash@npm:^4.17.0, lodash@npm:^4.17.15":
  version: 4.17.20
  resolution: "lodash@npm:4.17.20"

"mine@file:../mine::locator=app%40workspace%3A.":
  version: 1.0.0
  resolution: "mine@file:../mine#../mine::hash=6a93c5&locator=app%40workspace%3A."

"old-lodash@npm:lodash@4.17.15":
  version: 4.17.15
  resolution: "lodash@npm:4.17.15"

"semver@patch:semver@npm%3A^6.0.0#optional!builtin<compat/semver>":
  version: 6.3.0-beta.1
  resolution: "semver@patch:semver@npm%3A6.3.0#optional!builtin<compat/semver>::version=6.3.0&hash=5adc0c"
'''
POETRY = '''# This file is automatically @generated by Poetry 2.5.4 and should not be changed by hand.

[[package]]
name = "flask"
version = "2.0.1"
description = "A web framework."
optional = false
files = [
    {file = "flask-2.0.1.tar.gz", hash = "sha256:0a1b"},
]

[package.dependencies]
name = "not this one"
Werkzeug = {version = ">=2.0", markers = "python_version > \\"3\\""}

[[package]]
name = "mylib"
version = "0.1.0"

[package.source]
type = "directory"
url = "../mylib"

[[package]]
name = "tool"
version = "1.2.0"

[package.source]
type = "git"
url = "https://example.com/tool.git"

[metadata]
lock-version = "2.1"
'''
UV = '''version = 1
requires-python = ">=3.11"

[[package]]
name = "app"
source = { virtual = "." }
dependencies = [
    { name = "flask" },
]

[[package]]
name = "flask"
version = "2.0.1"
source = { registry = "https://pypi.org/simple" }
wheels = [
    { url = "https://example.com/flask-2.0.1-py3-none-any.whl", hash = "sha256:0a1b", size = 1 },
]

[[package]]
name = "mylib"
version = "0.1.0"
source = { editable = "../mylib" }

[[package]]
name = "no-version"
source = { git = "https://example.com/x.git?rev=main#0a1b" }

[[package]]
name = "tool"
version = "1.2.0"
source = { git = "https://example.com/tool.git?rev=main#0a1b" }

[package.metadata]
requires-dist = [{ name = "flask", specifier = ">=2" }]
'''


@pytest.mark.parametrize("name,text,ecosystem,expected", [
    ("yarn.lock", YARN_1, "npm", {("@acme/core", "7.12.13"), ("lodash", "4.17.20"), ("lodash", "4.17.15"), ("semver", "6.3.0-beta.1")}),
    ("yarn.lock", YARN_4, "npm", {("@acme/core", "7.12.13"), ("lodash", "4.17.20"), ("lodash", "4.17.15"), ("semver", "6.3.0-beta.1")}),
    ("poetry.lock", POETRY, "PyPI", {("flask", "2.0.1"), ("tool", "1.2.0")}),
    ("uv.lock", UV, "PyPI", {("flask", "2.0.1"), ("tool", "1.2.0")}),
], ids=["yarn 1", "yarn 4", "poetry", "uv"])
@pytest.mark.parametrize("newline", ["\n", "\r\n"], ids=["lf", "crlf"])
def test_other_lock_files(tmp_path, name, text, ecosystem, expected, newline):
    (tmp_path / name).write_bytes(text.replace("\n", newline).encode())
    deps = deps_check.read_deps(deps_check.find_manifests([str(tmp_path)]))
    assert {(d.name, d.version) for d in deps} == expected and {d.ecosystem for d in deps} == {ecosystem}
    lines = text.splitlines()
    assert all(d.name in lines[d.line - 1] for d in deps)


@pytest.mark.parametrize("name", ["yarn.lock", "poetry.lock", "uv.lock"])
@pytest.mark.parametrize("text", ["", "\n\n", "[[package]]", "[package.source]\ntype = \"git\"\n", "  version \"1.0.0\"\n",
                                  "name = \"a\"\nversion = \"1.0.0\"\n", "@\n  version 1\n", "\x00\xff"])
def test_a_broken_lock_file_gives_nothing(tmp_path, name, text):
    (tmp_path / name).write_text(text, encoding="latin-1")
    assert deps_check.read_deps([str(tmp_path / name)]) == []


def test_package_json_next_to_a_yarn_lock_is_not_read(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.17.0"}}))
    (tmp_path / "yarn.lock").write_text(YARN_1)
    other = tmp_path / "docs"
    other.mkdir()
    (other / "package.json").write_text(json.dumps({"dependencies": {"lodash": "^4.0.0"}}))
    deps = deps_check.read_deps(deps_check.find_manifests([str(tmp_path)]))
    assert {(d.version, d.file[len(str(tmp_path)) + 1:].replace("\\", "/")) for d in deps if d.name == "lodash"} == {
        ("4.17.20", "yarn.lock"), ("4.17.15", "yarn.lock"), ("4.0.0", "docs/package.json")}


def test_lock_files_follow_the_ignored_folders_and_are_not_scanned_as_code(tmp_path):
    for folder in ("app", "node_modules/x", "skipped"):
        (tmp_path / folder).mkdir(parents=True)
        (tmp_path / folder / "yarn.lock").write_text(YARN_1)
    assert [f.replace("\\", "/")[len(str(tmp_path)) + 1:] for f in deps_check.find_manifests([str(tmp_path)], ["skipped"])] == ["app/yarn.lock"]
    assert list(scan_engine.iter_files(str(tmp_path))) == []

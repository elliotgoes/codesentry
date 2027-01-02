# test_credential_files.py
# Secrets where they usually live: values without quotes, and files known by
# their name (.npmrc, id_rsa, Dockerfile). See also test_config_secrets.py. Every secret here is
# invented, and token-shaped ones are assembled at runtime.

import os
import subprocess
import time

import pytest

from codesentry.cli_main import main
from codesentry.history_scan import scan_history
from codesentry.scan_engine import file_kind, iter_files, scan, scan_file

SECRET = "Sup3rS3cretPw99"
TOKEN = "9f8a7b6c5d4e3f2a1b0c"
A = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"  # invented filler, 32 chars
KEY_HEADER = "-----BEGIN {}PRIVATE" + " KEY-----\nMIIE\n"
UNQUOTED, QUOTED, NETRC = "CS-SEC-023", "CS-SEC-007", "CS-SEC-025"


def _write(tmp_path, name, content):
    f = tmp_path / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(content, encoding="utf-8")
    return str(f)


def _hits(tmp_path, name, content, rule=UNQUOTED):
    return [f for f in scan_file(_write(tmp_path, name, content)) if f.rule_id == rule]


# ------------------------------------------------------------ values without quotes

@pytest.mark.parametrize("name,line", [
    (".env", f"DB_PASSWORD={SECRET}"),
    (".env.production", f"export API_KEY={TOKEN}"),
    (".env", f"SMTP_PASS = {SECRET}   # mailer"),
    (".env", f"API_KEY_PROD={TOKEN}"),
    (".env", f"DB_PASSWORD_2={SECRET}"),
    (".env", f"SECRET_KEY_BASE={TOKEN}"),
    (".env", f"AWS_SECRET_ACCESS_KEY={A}"),
    ("app.yml", f"  password: {SECRET}"),
    ("app.yaml", f"  clientSecret: {TOKEN}"),
    ("docker-compose.yml", f"      - POSTGRES_PASSWORD={SECRET}"),
    ("docker-compose.yml", f'      - "POSTGRES_PASSWORD={SECRET}"'),
    ("application.properties", f"spring.datasource.password={SECRET}"),
    ("app.ini", f"password = {SECRET}"),
    (".my.cnf", f"password={SECRET}"),
    ("deploy.sh", f"PGPASSWORD={SECRET} psql -h db -U app"),
    ("Dockerfile", f"ENV APP=web DB_PASSWORD={SECRET} PORT=80"),
    (".npmrc", f"//npm.internal/:_authToken={TOKEN}"),
    (".npmrc", f"_auth={TOKEN}"),
    ("app.yml", "  password: aB3(kL9#x"),            # brackets and symbols are fine in a password
    ("app.yml", "  password: admin123"),             # weak, but still a password
    (".env", f"# DB_PASSWORD={SECRET}"),             # a secret in a comment is still leaked
    ("app.yml", f"      - tesla-auth.sid={TOKEN}"),
    ("app.conf", f"signing.secretkey={TOKEN}"),
])
def test_unquoted_secret_is_found_once_and_masked(tmp_path, name, line):
    [hit] = _hits(tmp_path, name, line + "\n")
    assert hit.severity == "HIGH" and hit.snippet.endswith("****")
    assert not any(s in hit.snippet for s in (SECRET, TOKEN, A, "kL9", "admin123"))


@pytest.mark.parametrize("name,line", [
    # translated text: same keys, no secret
    ("messages_de.properties", "password=Passwort"),
    ("messages_zh.properties", "password=\\u5BC6\\u7801"),
    ("messages_pt.properties", "password=A senha precisa ter 8 caracteres"),
    ("fr.yml", "  reset_password_token: Réinitialiser"),
    ("en.yml", "  password: required"),
    # points at the secret instead of being it
    (".env", "DB_PASSWORD=$DB_PASS_1"),
    (".env", "DB_PASSWORD=${DB_PASS_1}"),
    (".env", "DB_PASSWORD=/run/secrets/db1"),
    ("app.yml", "  token: ${{ secrets.TOKEN_1 }}"),
    ("app.yml", "  password: {{ vault_db_password1 }}"),
    ("app.yml", "  password: !vault |"),
    ("app.yml", "  password: *db_password1"),
    ("app.yml", "  password: ENC[AES256_GCM,data:x1]"),
    ("app.yml", "  password: lookup('env', 'DB1')"),
    ("app.yml", "  password: {get_param: Password1}"),
    ("app.yml", "  api_key: os.environ/E2B_API_KEY"),
    ("app.yml", "  password: DB_PASSWORD_2"),
    ("app.yml", "  private_key: certs/server1.key"),
    ("app.yml", "  secret: arn:aws:secretsmanager:us-east-1:1:secret:db"),
    ("app.yml", "  token: https://auth.internal/v1/token"),
    # the name of something, not a token
    ("ingress.yaml", "  secret: web-tls-2"),
    ("PKG-INFO", "names of Kubernetes objects (`secret: web-tls-2`) are not"),   # the README in an installed package
    ("ingress.yaml", "  secret: quay_creds_jan_2026"),
    ("proxy.yaml", "  token: oauth2"),
    # the key only starts with the keyword
    ("app.yml", "  password_file: secrets1.txt"),
    ("app.yml", "  token_ttl: 86400s"),
    ("app.yml", "  secretName: web-9f8a7b6c5d"),
    ("app.yml", "  author: someone1"),
    ("app.yml", "  bypass: feature1"),
    ("app.yml", "  passwords: argon2id"),
    # placeholders, masks, versions, comments
    (".env.example", "DB_PASSWORD=changeme123"),
    (".env.example", "API_KEY=your_api_key_1"),
    (".env.example", "API_KEY=<api-key-1>"),
    ("app.yml", "  password: ********"),
    ("app.yml", "  password: #filled in by CI 1"),
    ("app.yml", "  token: 1.15.2"),
    ("app.yml", "  image: registry.local/api-token:2024-01-15"),
])
def test_other_unquoted_values_are_not_secrets(tmp_path, name, line):
    assert [f.rule_id for f in scan_file(_write(tmp_path, name, line + "\n"))
            if f.rule_id in (UNQUOTED, QUOTED)] == []


@pytest.mark.parametrize("name,line", [
    ("docker-compose.yml", "      - POSTGRES_PASSWORD=postgres"),
    ("docker-compose.yml", '      - "POSTGRES_PASSWORD=postgres"'),
    (".env", "REDIS_PASSWORD=redis-main-pass  # local"),
    ("app.properties", "key.store.password=android"),
])
def test_password_made_only_of_letters_counts_when_it_is_the_whole_line(tmp_path, name, line):
    [hit] = _hits(tmp_path, name, line + "\n")
    assert hit.snippet.endswith("****")


@pytest.mark.parametrize("name,line", [
    (".drone.yml", "    from_secret: docker_password"),       # the name of a secret, not its value
    ("deploy.sh", "PASSWORD=O$(openssl rand -base64 6)_1"),   # made on the spot
    ("deploy.sh", "sed -i 's,password=.*,password=\\1'$DB_PASSWORD',' app.properties"),
    ("users.yml", "  password: $2b$10$" + A),                 # the hash, not the password
    ("users.conf", "password = {SHA}" + A),
    ("app.yml", "  root_password_sha2: " + TOKEN),
    ("app.yml", "  refresh-token-validity: 172800"),
    ("run.sh", "export PASSWORD=secret && ./run"),            # a word in the middle of a command
    ("nl.yml", "  password: Wachtwoord"),
])
def test_names_hashes_and_commands_are_not_secrets(tmp_path, name, line):
    assert _hits(tmp_path, name, line + "\n") == []


@pytest.mark.parametrize("name,line,secret", [
    (".env", "MINIO_SECRET_KEY=minioadmin", "minioadmin"),                  # a plain word that is all the line says
    ("app.ini", "jwt_secret = supersecret", "supersecret"),
    ("docker-compose.yml", "      AWS_SECRET_ACCESS_KEY: minio123", "minio123"),
    ("run.sh", "  -e POSTGRES_PASSWORD=mydatabase \\", "mydatabase"),       # one argument per line
    ("run.sh", "-Djavax.net.ssl.trustStorePassword=keepitsafe \\", "keepitsafe"),
    ("app.yml", "password: pa$$word1", "pa$$word1"),                         # docker-compose writes $ as $$
    (".env", "DB_PASSWORD=@dmin123", "@dmin123"),
    (".env", "VAULT_TOKEN=s." + A[:24], A[:24]),                             # dots do not make it a name
    ("app.yml", "senha: Cora\u00e7\u00e3o123", "Cora\u00e7\u00e3o123"),
])
def test_weak_and_unusual_secrets_are_reported_and_masked(tmp_path, name, line, secret):
    found = _hits(tmp_path, name, line + "\n")
    assert len(found) == 1 and secret not in found[0].snippet


@pytest.mark.parametrize("name,line", [
    ("users.yml", "    update_password: on_create"),                         # Ansible
    ("server.yml", "client_auth: jwt,cert"),
    ("postgresql.conf", "password_encryption = scram-sha-256"),
    ("key.yml", "passphrase_encoding: base64"),
    ("app.ini", "REFRESH_TOKEN_LIFETIME = 1209600"),
    ("app.yml", "passwordMtime: 2026-12-31T10:00:00Z"),
    ("app.yml", "item: {secret: true}"),
    ("values.yaml", "tlsSecret: my-k8s-tls"),
    ("app.yml", "api_key: provider-key"),
    (".env", "MAPS_API_KEY=maps-api-key"),                                   # what to put there
    ("search.yml", "tokens.0.token: unders\u00f8g"),                          # text in another language
    ("form.yml", "password: Palavra-passe"),
    ("app.yml", "secret: registry-login"),
    ("app.yml", "secret: urn:k8s:secret:db1:key"),                           # where the secret is
    ("app.yml", "password: vault:secret/data/db1#password"),
    ("app.yml", "password: item.login_2"),
    ("app.properties", "mail.reset.password.body=com/acme/mail/reset_password.tmpl"),
    ("db.conf", "password=@DB_PASSWORD_1@"),                                 # filled in by the build
    ("openapi.yaml", "token: LOGIN_ERROR_VIEW?error={msg}"),
    ("fix.sh", "sed -i 's/^password=.*$/password=\\1/' app.ini"),
    ("pnpm-lock.yaml", "      '@azure/core-auth': 1.10.0(supports-color@8.1.1)"),
    ("sealed.yaml", "    password: AgB" + A * 8),                            # encrypted to be committed
])
def test_settings_references_and_encrypted_values_are_not_secrets(tmp_path, name, line):
    assert _hits(tmp_path, name, line + "\n") == []


def test_what_closes_a_list_is_not_part_of_the_secret(tmp_path):
    plain, comma, both = _hits(tmp_path, "app.yml", f"password: {SECRET}\npassword: {SECRET},\n- {{password: {SECRET}}}\n")
    assert plain.fingerprint == comma.fingerprint == both.fingerprint
    assert SECRET not in comma.snippet + both.snippet


def test_quoted_values_are_left_to_the_quoted_rule(tmp_path):
    path = _write(tmp_path, ".env", f'DB_PASSWORD="{SECRET}"\n')
    assert [f.rule_id for f in scan_file(path)] == [QUOTED]


def test_unquoted_rule_stays_out_of_source_code_and_docs(tmp_path):
    for name in ("a.py", "a.js", "README.md", "notes.txt"):
        assert _hits(tmp_path, name, f"password={SECRET}\n") == [], name


def test_unquoted_rule_can_be_silenced(tmp_path):
    assert _hits(tmp_path, ".env", f"DB_PASSWORD={SECRET}  # nosec\n") == []
    assert _hits(tmp_path, "a.yml", f"password: {SECRET}  # codesentry:ignore[{UNQUOTED}]\n") == []


def test_unquoted_rule_is_linear_on_long_lines(tmp_path):
    lines = ["a" * 100_000, "token_" * 16_000, "aB3-_." * 16_000, "_-" * 50_000,
             "token: " * 14_000, "token=" * 16_000, "password=" + "x1" * 50_000]
    path = _write(tmp_path, "min.yml", "\n".join(lines) + "\n")
    start = time.perf_counter()
    scan_file(path, max_file_bytes=0)
    assert time.perf_counter() - start < 5


# ------------------------------------------------------------ files known by their name

@pytest.mark.parametrize("name,content,rule", [
    ("server.pem", KEY_HEADER.format("RSA "), "CS-SEC-002"),
    ("certs/server.key", KEY_HEADER.format(""), "CS-SEC-002"),
    ("AuthKey_ABC.p8", KEY_HEADER.format(""), "CS-SEC-002"),
    (".ssh/id_rsa", KEY_HEADER.format("RSA "), "CS-SEC-002"),
    (".ssh/id_ed25519", KEY_HEADER.format("OPENSSH "), "CS-SEC-002"),
    (".npmrc", "//registry.npmjs.org/:_authToken=npm" + "_" + A + "wxyz\n", "CS-SEC-011"),
    (".pypirc", f"[pypi]\nusername = __token__\npassword = pypi-{A}\n", UNQUOTED),
    (".aws/credentials", f"[default]\naws_secret_access_key = {A}\n", UNQUOTED),
    (".git-credentials", f"https://me:{SECRET}@git.internal\n", "CS-SEC-008"),
    (".netrc", f"machine git.internal login me password {SECRET}\n", NETRC),
    ("_netrc", f"machine git.internal\n  login me\n  password {SECRET}\n", NETRC),
    ("Dockerfile", f"ARG API_KEY={TOKEN}\n", UNQUOTED),
    ("Dockerfile.prod", f"ENV API_KEY={TOKEN}\n", UNQUOTED),
    ("api.Dockerfile", f"ENV API_KEY={TOKEN}\n", UNQUOTED),
    ("Containerfile", f'ENV API_KEY="{TOKEN}"\n', QUOTED),
    ("prod.tfvars", f'db_password = "{SECRET}"\n', QUOTED),
])
def test_folder_scan_opens_credential_files(tmp_path, name, content, rule):
    _write(tmp_path, name, content)
    found = scan([str(tmp_path)])
    assert rule in {f.rule_id for f in found}
    assert not any(s in f.snippet for f in found for s in (SECRET, TOKEN, A))


def test_file_kind_keeps_the_real_extension_first():
    assert file_kind("src/dockerfile_utils.py") == ".py"
    assert file_kind("Dockerfile.md") == ".md"
    assert file_kind("DOCKERFILE") == file_kind("Dockerfile-dev") == ".dockerfile"
    assert file_kind(".env.local") == ".env"
    assert file_kind("app.PY") == ".py"


def test_only_secret_rules_apply_to_credential_files_and_dockerfiles(tmp_path):
    for name in ("Dockerfile", ".npmrc", ".pypirc", ".netrc", "credentials", "server.pem", "prod.tfvars"):
        path = _write(tmp_path, name, "debug = true\nhost = 0.0.0.0\nCMD eval(x)\n")
        assert scan_file(path) == [], name


def test_unrelated_files_are_still_not_opened(tmp_path):
    for name in ("id_rsa.pub", "photo.png", "style.css", "data.bin"):
        _write(tmp_path, name, f"API_KEY={TOKEN}\n")
    assert list(iter_files(str(tmp_path))) == []


def test_netrc_placeholders_are_ignored(tmp_path):
    for value in ("<password>", "$NETRC_PASSWORD", "changeme123"):
        assert _hits(tmp_path, ".netrc", f"machine x login y password {value}\n", NETRC) == [], value


def test_fine_grained_github_token(tmp_path):
    token = "github" + "_pat_" + A[:22] + "_" + A + A[:27]
    [hit] = _hits(tmp_path, "a.py", f'x = "{token}"\n', "CS-SEC-003")
    assert A[:8] not in hit.snippet


# ------------------------------------------------------------ the whole tool

def test_env_file_fails_the_build_and_the_secret_is_never_printed(tmp_path, capsys):
    _write(tmp_path, ".env", f"DB_PASSWORD={SECRET}\n")
    for fmt in ("text", "json", "sarif", "html"):
        assert main([str(tmp_path), "-f", fmt]) == 1, fmt
        out = capsys.readouterr().out
        assert UNQUOTED in out and SECRET not in out, fmt
    assert main([str(tmp_path), "--exclude", ".env"]) == 0  # as the README says


def test_history_finds_removed_credential_files(tmp_path):
    def git(*args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=tmp_path,
                       check=True, capture_output=True)

    git("init", "-q")
    _write(tmp_path, "Dockerfile", f"FROM scratch\nENV DB_PASSWORD={SECRET}\n")
    _write(tmp_path, ".netrc", f"machine git.internal login me password {SECRET}\n")
    git("add", "."); git("commit", "-qm", "first")
    os.remove(tmp_path / "Dockerfile"); os.remove(tmp_path / ".netrc")
    git("commit", "-qam", "remove")
    assert {f.rule_id for f in scan_history(str(tmp_path))} == {UNQUOTED, NETRC}

# test_translations.py
# In the file with the texts of an interface, "password" is followed by the word for password in that
# language. A program in 60 languages had 22,000 of these reported as secrets.
import pytest

from codesentry.scan_engine import is_translation, scan

SECRET = "Sup3rS3cretPw99"
TOKEN = "9f8a7b6c5d4e3f2a1b0c"


def _rules(tmp_path, name, line):
    f = tmp_path / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(line + "\n", encoding="utf-8")
    return [x.rule_id for x in scan([str(tmp_path)])]


@pytest.mark.parametrize("name,line", [
    ("locales/de/login.json", '  "password": "Passwort",'),
    ("i18n/pt-BR.json", '  "noPassword": "Nenhuma",'),
    ("translations/nb.json", '  "access_token": "Tilgangstoken",'),
    ("lang/fr.php", "  'password' => 'motdepasse',"),
    ("src/i18n/messages.ts", "  password: 'wachtwoord',"),
    ("messages_cs.properties", "console-password=Heslo:"),
    ("messages_es.properties", "login.password=Contrase\\u00f1a"),
    ("messages_es.properties", "login.password=Contrase&ntilde;a"),
    ("config/locales/pt.yml", "  password: Palavra-passe"),
    ("es.yml", "  password: Contrase\u00f1a"),
    ("conf/locale/locale_de-DE.ini", "auth_source = Authentifizierungsquelle"),
])
def test_a_translated_label_is_not_a_secret(tmp_path, name, line):
    assert _rules(tmp_path, name, line) == []


@pytest.mark.parametrize("name,line,rule", [
    ("locales/de/login.json", f'  "password": "{SECRET}",', "CS-SEC-007"),
    ("lang/fr.php", f"  'api_key' => '{TOKEN}',", "CS-SEC-024"),
    ("messages_cs.properties", f"db.password={SECRET}", "CS-SEC-023"),
    ("locales/de/login.json", '  "hint": "gh' + 'p_' + TOKEN * 2 + '"', "CS-SEC-003"),      # known by its format
])
def test_a_random_value_is_still_reported_there(tmp_path, name, line, rule):
    assert _rules(tmp_path, name, line) == [rule]


def test_a_word_is_a_password_anywhere_else(tmp_path):
    assert _rules(tmp_path, "config/login.json", '  "password": "letmein",') == ["CS-SEC-007"]


@pytest.mark.parametrize("path", """
    locales/es/login.json lang/de.php i18n/nb.yml config/locales/devise.de.yml theme/messages/messages_cs.properties
    content/Language_de.properties messages.properties translations/messages.nb.yml components/ring/translations/ca.json
    static/i18n-messages/de.json src/locales/kab-DZ/translation.json pt-BR.json zh-Hans.json sr_RS@latin.json
    conf/locale/locale_de-DE.ini langs/pt_BR.js lang\\en\\auth.php locale/en/LC_MESSAGES/app.js
""".split())
def test_translation_files(path):
    assert is_translation(path)


@pytest.mark.parametrize("path", """
    config/database.yml app_id.json application-it.yml docker-compose.it.yml application-it.properties .env
    login.cy.js src/messages/send.ts user_id.js id.js src/lang/Foo.java language-server/src/config.ts language/model.go
    locals.tf values-id.yaml src/language.py
""".split())
def test_other_files(path):
    assert not is_translation(path)

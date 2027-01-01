# Paused: secrets in brackets and under the key `pass`

Temporary folder: remove it (`git rm -r wip`) before opening a pull request.

## Goal

CS-SEC-007 and CS-SEC-023 must also report:

1. Assignment through brackets, in every language: `$config['db_password'] = '...'`, `$db['default']['password'] = '...'`, `os.environ["DB_PASSWORD"] = "..."`, `config[:password] = "..."`, `process.env['API_TOKEN'] = '...'`.
2. `pass` as a whole word of the key: `define('DB_PASS', '...')`, `'pass' => '...'`, `pass: '...'`, `smtpPass`.

They must not report translations (`$_['entry_password'] = 'Password';`, `$string['password'] = 'Your password';`, `$lang['password'] = '...'`) or the words `bypass`, `passed`, `passive`, `pass_rate`, `passport`, `compass`.

Done when: the lines above are reported and masked; both cases have tests in the style of `tests/test_detection_fixes.py`; long lines still scan in linear time (`test_long_minified_lines_scan_in_linear_time`); `pytest` and `python -m codesentry .` pass; the final version was run on packages not used to tune it.

## Where it stands

- Branch `claude/adoring-newton-vuk3wn`, fast-forwarded to `38cfaf4` (CS-SEC-023, from `claude/eloquent-einstein-a2ssol`). That branch is not in `main` and has no pull request.
- No rule was changed yet. The 282 tests pass, and every example in "Goal" still gives "No issues found".
- Brackets: measured on the tuning sample. `pass`: not measured yet.

## Measured so far (tuning sample, 337,251 files)

2,638 assignments of the form `...key'] = 'value'` or `...key] = 'value'` with a secret-looking key:

| Value filter | Reported |
|---|---|
| The one CS-SEC-007 uses today | 866, mostly translations (Piwigo, OpenCart, Moodle, DokuWiki, Mantis) |
| The strict one of CS-SEC-023 (`_secret_in_array`) | 24 |

Of those 24, 4 are names and not secrets: `auth_type = v3applicationcredential` (Ansible), `auth_type = oauth-m2m` (MLflow), `org.matrix.msc3231.login.registration_token` (matrix-js-sdk) and `authlib_default_flavor = md5raw` (Postfixadmin). The 842 values the strict filter drops were not reviewed yet.

## Decisions

- Extend CS-SEC-007 instead of adding a rule. The ids CS-SEC-023 and CS-SEC-024 already clash between open branches (see "To tell the owner").
- Bracket values go through the strict filter, not the one CS-SEC-007 uses for plain assignments.
- Brackets only with `=`, not `:`. A ternary such as `x ? opts['token'] : 'default'` is not an assignment.
- Only a quoted key or a Ruby symbol. A bare `[password]="expr"` is Angular property binding, in `.html` and `.ts`.
- Pattern shape: `(?:(?P<index>['\"]?\s*\])|['\"]?)\s*[:=]\s*`. Writing `['\"]?\s*\]?\s*[:=]` puts two `\s*` side by side and is quadratic on a long run of spaces.
- `pass` is an alternative without the `\w{0,40}` tail: `(?:(?i:password|...|auth)\w{0,40}|(?i:pass))`. What follows the key must be a quote, a bracket or the operator, so `pass_rate`, `passed` and `passport` fail on their own. The boundary before the keyword already leaves out `bypass` and `compass`.
- `_PASSWORD_END` in `rules_secrets_extra.py` needs `pass` too, so that `'pass' => 'hunter2'` counts as a password.
- `_secret_in_array` lives in `rules_secrets_extra.py`, which imports `rules_db.py`. To use it in CS-SEC-007, move it and its regexes to `rules_db.py` and import it back.

## Still to check in the data

- `pass` with other meanings: `proxy_pass` (nginx, a URL), `render_pass`, `low_pass`, `season_pass`, test results (`pass: 'passed'`), labels (`'pass' => 'Password'`), and `byPass` / `by_pass` / `by-pass`.
- Whether `pass: 'word'` in CS-SEC-007 needs the strict filter as well.
- Keys with a tail: `DB_PASS2`, `DB_PASS_PROD`.
- A value equal to its own index: compiled TypeScript enums (`T["X1"] = "X1"`) and Python defaults (`Literal["v2token"] = "v2token"`).
- `||=` and `??=` after the bracket. None seen in the sample so far.

## Next steps

1. Review the dropped bracket values (`brackets.py "=" looseonly`) and the 4 names above; adjust the filter.
2. Do the same for `pass` with `:`, `=`, `=>` and `define()`.
3. Change `SECRET_KEY`, the pattern and the check of CS-SEC-007, and `_PASSWORD_END`. Update the README row on secrets.
4. Write the tests, including a line for the linear-time test with brackets and long runs of spaces.
5. Run the old and the new scanner on the held-out packages and compare. Do not look at them before this step.
6. Run `pytest` and `python -m codesentry .`, remove this folder, commit and push. No pull request unless the owner asks.

## Rebuilding the sample

The downloads were in a temporary folder and are not in the repository. `tune.txt` is the tuning set, `hold.txt` the held-out set. Nothing is extracted or run.

```
python3 -I fetch.py <folder> tune.txt
python3 -I collect.py tune.jsonl <folder>/*
python3 brackets.py "=" strict tune.jsonl
```

`<folder>` must exist. Also cloned from GitHub: `opencart/opencart` and `bcit-ci/codeigniter3-translations` (tuning); `mybb/mybb`, `thorsten/phpMyFAQ`, `SimpleMachines/SMF` and `salesagility/SuiteCRM` (held out). `collect.py` takes folders too. Three held-out packages did not download: `apache-superset`, `electrum`, `logstash-core`.

## To tell the owner

CS-SEC-023 means three things in three unmerged branches: PHP arrays and Ruby hashes (`claude/eloquent-einstein-a2ssol`), unquoted config values (pull request 1, `claude/exciting-gates-0qhh15`, which also takes CS-SEC-024) and unquoted config values again (`fix/history-config-and-missed-secrets`). Whichever is merged second needs a new id: `test_rule_ids_are_unique` fails otherwise.

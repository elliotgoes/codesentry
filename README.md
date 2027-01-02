# CodeSentry

Fast, dependency-free static scanner that finds **hardcoded secrets** and **common vulnerabilities** in your source code.

- Zero dependencies (pure Python 3.10+)
- Detects secrets, injection, unsafe deserialization, weak crypto, memory-unsafe C calls and risky configs
- Every finding includes a CWE id and a fix suggestion
- Secrets are masked in reports
- Output as text, JSON or **SARIF** (GitHub code scanning)
- CI-friendly exit codes

## Install

```bash
pip install git+https://github.com/Acebmoon/codesentry.git
```

Or from a clone:

```bash
git clone https://github.com/Acebmoon/codesentry.git
cd codesentry
pip install .
```

## Usage

```bash
codesentry path/to/project
codesentry app.py src/ --min-severity MEDIUM
codesentry . --exclude "tests/*" --format json -o report.json
codesentry . --format sarif -o results.sarif
python -m codesentry .
```

| Option | Description |
|---|---|
| `-f, --format` | `text` (default), `json`, `sarif`, `html` |
| `-s, --min-severity` | Report only `LOW`, `MEDIUM` or `HIGH` and above |
| `--min-confidence` | Report only what it is at least this sure of: `LOW` (default, everything), `MEDIUM` or `HIGH` |
| `--fail-on` | Exit code 1 if a finding at/above this level exists (default `HIGH`) |
| `-e, --exclude` | Glob to skip, repeatable. Matched against the path relative to the scanned folder (`tests/*`, `sub/**`, `**/fixtures/*`) and against the file or folder name (`*.min.js`, `tests`) |
| `--staged` | Report only what the staged changes add, for a git hook |
| `--diff REF` | Report only what was added since this branch, tag or commit, e.g. `origin/main` |
| `--write-baseline` | Accept every finding of this run and write them to this file |
| `--baseline` | Leave out the findings accepted in this file, and report only the new ones |
| `--max-file-size` | Skip files larger than this many bytes (default `1000000`, `0` = no limit). Skipped files are listed on stderr and, in SARIF, under `invocations` |
| `-j, --jobs` | Processes that share a big scan (default: one per CPU, at most 8) |
| `-o, --output` | Write the report to a file |

Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` usage error.

Secrets are masked in every format: only the secret itself is hidden (`password = "****"`), and typed tokens keep their public prefix (`AKIA****`).

### Severity and confidence

Severity says how bad a finding would be. Confidence says how sure it is that the finding matters:

| Confidence | What it means |
|---|---|
| `HIGH` | The line itself is the mistake: a key of a known format, a password that mixes letters and digits, a check turned off |
| `MEDIUM` | It depends on something the line does not show: where the data of an `eval` comes from, or whether a value made only of letters is a password |
| `LOW` | A place to look at, such as a service listening on `0.0.0.0` |

In tests, examples and documentation the confidence is one level lower. Those findings go further down in the list and are never hidden, because real keys leak there too. To leave out the least certain ones, use `--min-confidence MEDIUM`.

## Windows executable and menu

Run `codesentry` with no arguments to open the interactive menu (banner, numbered options, JSON report export).
The Windows `.exe` is built by GitHub Actions and attached to each release as `codesentry-windows.exe`:
double-click it, or run it from a terminal.

Other platforms (attached to each release too):

| System | File | Install |
|---|---|---|
| Debian / Ubuntu | `codesentry_<version>_amd64.deb` | `sudo apt install ./codesentry_*_amd64.deb`, then run `codesentry` |
| Fedora / RHEL | `codesentry-<version>-1.x86_64.rpm` | `sudo dnf install ./codesentry-*.x86_64.rpm` |
| Arch Linux | `codesentry-<version>-1-x86_64.pkg.tar.zst` | `sudo pacman -U codesentry-*.pkg.tar.zst` |
| macOS Apple Silicon | `codesentry-macos-arm64.tar.gz` | `tar -xzf codesentry-macos-arm64.tar.gz` |
| macOS Intel | `codesentry-macos-intel.tar.gz` | `tar -xzf codesentry-macos-intel.tar.gz` |

The macOS and Windows binaries are not code-signed. On macOS run `xattr -d com.apple.quarantine codesentry` once
(or right-click > Open); on Windows click "More info > Run anyway" in SmartScreen.

To build it yourself:

```
py -m pip install pyinstaller
py -m PyInstaller --onefile --name codesentry exe_entry.py
```

## Website check

`codesentry --site https://example.com --i-have-permission` (or menu option 3, `Scan website`) runs a **passive** check of a live site: about 100 plain GET/OPTIONS requests, a few at a time. Nothing is guessed, fuzzed, logged into or exploited, so only use it on sites you own or may test (the flag and the menu question exist for that). Add `--deps` (or answer Y in the menu) to also check the JavaScript libraries the site loads against OSV.dev; only library names and versions are sent.

| Area | What it looks for |
|---|---|
| Transport | plain HTTP, HTTPS redirecting to HTTP, no redirect to HTTPS, untrusted or soon-to-expire certificate, TLS 1.0/1.1 still accepted, missing or short HSTS, mixed content |
| Headers | missing or weak Content-Security-Policy (`unsafe-inline`, wildcards), clickjacking protection, `nosniff`, Referrer-Policy, Permissions-Policy; server and framework versions |
| Cookies | missing `Secure`, `HttpOnly`, `SameSite`; pages that set a cookie and can be cached |
| CORS and methods | origin reflection (worse with credentials), `*` with credentials, PUT/DELETE/TRACE enabled |
| Exposed files | about 90 paths: `.git`, `.env`, `.htpasswd`, backups and SQL dumps, logs, `phpinfo()`, Spring Boot Actuator, debug consoles, Swagger/OpenAPI, phpMyAdmin, WordPress extras, directory listings. Each one is verified by its content, so a custom 404 page or a single-page app that answers 200 for everything is not reported |
| Page content | debug consoles, stack traces and SQL/PHP errors, password forms over HTTP or using GET, POST forms without a CSRF token, third-party scripts without integrity, comments that mention passwords or tokens, `robots.txt` pointing at sensitive-looking paths |
| JavaScript | secrets (same rules as the code scan), Supabase `service_role` keys (HIGH) and anon keys (a reminder to check Row Level Security), other embedded JWTs, development and private addresses, source maps left on the server, libraries with known vulnerabilities (`--deps`) |

Findings use the rule ids `CS-WEB-001..034` (library findings carry the OSV id) and appear in every format (`-f html`, `json`, `sarif`). A passive scan sees configuration and leaks; it cannot find logic bugs, injection or broken access control, which need a human or an active scanner.

## Ignoring false positives

Add a `nosec` or `codesentry:ignore` comment to the line, in any comment style (`#`, `//`, `/* */`, `<!-- -->`, `--`). The marker must be a whole word inside the comment, so `nosecurity` or a string containing "nosec" do not silence anything.

To silence only some rules, list them: `# codesentry:ignore[CS-SEC-007]` or `// nosec[CS-INJ-001, CS-CFG-002]`.

Say why, and until when, after the marker. Past that day the finding comes back:

```python
# codesentry:ignore[CS-SEC-007] until=2027-06-01 key of the old server, goes away with it
token = "..."
```

`codesentry:ignore` can sit at the end of the line or, as here, alone on the line before (`nosec` only at the end). The report counts what comments silence, and how many of them give no reason.

## Only what changed

```bash
codesentry --staged              # what the next commit adds
codesentry --diff origin/main    # what this branch adds, with what is not committed yet
```

Both versions of each changed file are scanned, and what the old one already had is left out, also when the code only moved to another line or file. So an old project can refuse new problems from the first day.

To check every commit with [pre-commit](https://pre-commit.com):

```yaml
repos:
  - repo: https://github.com/Acebmoon/codesentry
    rev: v0.9.0
    hooks:
      - id: codesentry          # or codesentry-all, which scans the whole repository
```

Without pre-commit, save this as `.git/hooks/pre-commit` and make it executable:

```bash
#!/bin/sh
exec codesentry --staged
```

## Starting in an existing project

The first scan of an old project can bring hundreds of findings. Accept the ones that are there today and, from then on, see only the new ones:

```bash
codesentry . --write-baseline .codesentry-baseline
codesentry . --baseline .codesentry-baseline
```

Commit the file, so the CI uses it too. It lists the rule, the path and the masked line of each finding, so a review can see what was accepted. A finding stays accepted when its line moves. It is new again when the line, the secret in it or the path of the file changes, and when the same line shows up once more.

The file never holds a secret: only 16 bits of its salted hash, enough to notice that it changed and too few to confirm a guess. Fix the accepted ones over time and write the file again. Keep its name without an extension, or a scan without `--baseline` will read the lines in it as code.

## Which files are scanned

Source code and config files go by extension, plus `.html`, `.md` and `.txt`. A copy goes by the name before it: `config.yml.example`, `settings.py.dist` and `wp-config.php.bak` are read as YAML, Python and PHP. These are opened too, and only the secret rules apply to them:

| Files | What usually leaks there |
|---|---|
| `Dockerfile*`, `*.Dockerfile`, `Containerfile` | secrets in `ENV` and `ARG` |
| `.npmrc`, `.pypirc`, `.netrc`, `.git-credentials`, `.my.cnf`, `~/.aws/credentials` | registry tokens, passwords, access keys |
| `.pem`, `.key`, `.p8`, `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519` | private keys |
| `.tfvars`, `.tfstate` | Terraform variables, and every password the state keeps in plain text |
| `.sql`, `.har`, `.ipynb`, `.plist`, `.rst`, `.example`, `.template` and similar | dumps, browser recordings, notebooks, documents and templates with a real value left in |
| files without extension: `Makefile`, `Jenkinsfile`, `.bashrc`, scripts | passwords in `export` and in commands. Programs, which have no extension either, are left alone |
| `.gradle`, `.groovy`, `.scala`, `.swift`, `.dart`, `.ex`, `.hs`, `.pl`, `.ps1`, `.bat` and a few more | languages that have no rules of their own here |

In `.env`, YAML, INI, `.properties`, shell, Dockerfiles, templates and files without extension a secret is found with or without quotes (`DB_PASSWORD=...`, `password: ...`). Without quotes, a password made only of letters (`POSTGRES_PASSWORD=postgres`) is reported when it is the whole line, and so is a word under another secret key when it is written as `MINIO_SECRET_KEY=minioadmin` or `jwt_secret = supersecret`; labels (`password=Passwort`), states (`password: required`) and names (`secret: web-tls-2`) are not. References (`${VAR}`, `!vault`, `/run/secrets/db`), password hashes, encrypted values and placeholders are skipped.

In the files that hold the texts of an interface (`locales/`, `i18n/`, `lang/`, `pt-BR.json`, `messages_de.properties`) `"password": "Passwort"` is a translation: under a secret name, only values that no text looks like are reported there. Keys known by their own format are reported as usual.

A local `.env` that git ignores is scanned as well. If you don't want that on your machine, run with `--exclude .env` instead of adding it to `.codesentryignore`: that way the CI still catches one that gets committed.

## Rules

CodeSentry ships 193 rules. Every finding shows its rule ID, CWE and a fix suggestion. List them with `python -c "from codesentry.rules_db import RULES; [print(r.id, r.severity, r.name) for r in RULES]"`.

| Area | Rule IDs | What it catches |
|---|---|---|
| Secrets | CS-SEC-001..091 | keys of about 90 services, known by their own format whatever the variable is called: AWS, GitHub, GitLab, Slack, npm, PyPI, Docker Hub, Stripe, Mercado Pago, Google, Azure, Grafana, Vault, Supabase, OpenAI and other AI services; private/PGP keys; JWTs; hardcoded passwords, with or without quotes, also assigned through brackets (`config['password'] = ...`), in PHP arrays, `define()` and Ruby hashes; credentials in URLs, Basic headers and `.netrc`; ASP.NET machineKey |
| Injection | CS-INJ-001..016 | `eval`/`exec`, OS commands, SQL/NoSQL/LDAP/XPath built from variables, SSTI, PHP command calls, LLM output executed as code |
| Files and requests | CS-PTH, CS-LFI, CS-SSR, CS-RED, CS-UPL | path traversal, file inclusion, SSRF, open redirects, unsafe uploads |
| XSS and DOM | CS-XSS-001..006 | `dangerouslySetInnerHTML`, `v-html`, HTML sinks, `postMessage('*')`, message listeners, request data in the HTML of a Python answer |
| Web config | CS-CSR, CS-COR, CS-CFG-003/004, CS-HST, CS-SES, CS-GQL, CS-PRO, CS-PUB | disabled CSRF, loose CORS, trust proxy, wildcard hosts, cookie flags, GraphQL introspection, prototype pollution, secrets in variables that go to the browser (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`...) |
| Auth and crypto | CS-JWT, CS-CRY, CS-TLS | unverified JWTs, MD5/SHA-1, ECB/DES/RC4, fast password hashes, predictable random numbers, disabled TLS checks |
| Deserialization and XML | CS-DES-001..011, CS-XXE | pickle, PHP `unserialize`, Java/.NET/Ruby/Node gadgets, ViewState MAC off, XXE |
| CI/CD | CS-CI-001..009 | untrusted GitHub context in `run:`, `pull_request_target`, `write-all`, unpinned actions, remote scripts piped to a shell |
| Kubernetes and Docker | CS-K8S-001..007 | privileged pods, host namespaces, root, docker.sock, anonymous access |
| Cloud and Terraform | CS-IAM, CS-TF | wildcard principals/actions, public ACLs, open security groups, IMDSv1, unencrypted storage |
| Frameworks | CS-CFG-005..010 | Spring Actuator/H2, Laravel/PHP debug, ASP.NET trace and debug |
| Memory safety and misc | CS-MEM-001, CS-CFG-001/002 | `gets`/`strcpy`, debug mode, bind to `0.0.0.0` |

### Python is read by its structure

Most files are checked line by line. Python files are read with Python's own parser, so CodeSentry knows what a name stands for (`from os import system as run`), what a variable holds at that point, where a call of several lines ends, and what is only a docstring. It also follows data from a request (Flask, Django, FastAPI, Tornado, Bottle, AWS Lambda) to the place where it does harm:

```python
name = request.args["file"]
path = os.path.join(UPLOADS, name)
open(path)                                      # CS-PTH-001, HIGH

os.system("ping -c 1 " + shlex.quote(host))     # nothing to report
```

A fixed text, a number and the parameters of a query are not reported. After a check such as `if name in ALLOWED`, the value is no longer taken as certain trouble. Values are followed inside a function, not from one function or file to another. The code is only read, never run. What this version of Python cannot read (Python 2, a template) is checked line by line, like the other languages.

## GitHub Actions

```yaml
- uses: actions/checkout@v4
  with:
    fetch-depth: 0              # the whole history, which only-changed needs
- uses: Acebmoon/codesentry@v0.9.0
  with:
    only-changed: true          # in a pull request, report only what it adds
    args: |                     # more options, one per line
      --fail-on=MEDIUM
```

All three inputs are optional. The other one is `paths`: files and folders to scan, one per line (default: everything). The action runs on the Python that the runner already has and sends nothing anywhere.

To see the findings in the Security tab of the repository, give the job `permissions: security-events: write` and upload the report:

```yaml
- uses: Acebmoon/codesentry@v0.9.0
  with:
    args: |
      --format=sarif
      --output=codesentry.sarif
- uses: github/codeql-action/upload-sarif@v4
  if: always()                  # also when there are findings, which end the step above with an error
  with:
    sarif_file: codesentry.sarif
```

## Development

```bash
pip install -e ".[dev]"
pytest
```

A new rule goes in one of the `codesentry/rules_*.py` files, and its example in `rules_examples.py`: a line that it must report and the same thing done the right way. A test checks that the first one is reported and that no rule reports the second one; a rule without an example fails.

## Limitations

CodeSentry looks for patterns, in Python by the structure of the code and in the other languages line by line. It may produce false positives, it does not follow a value from one function or file to another, and it cannot replace a full security review or a data-flow SAST tool. Use it as a fast first line of defense.

## License

MIT

## Acknowledgements

The extra rule packs (`CS-SEC-009` and up) were designed after studying the vulnerability classes documented in [Claude-BugHunter](https://github.com/elementalsouls/Claude-BugHunter) (code MIT, content CC BY 4.0). That project is an offensive bug-bounty toolkit; CodeSentry only borrows the *classes of weakness* and detects them in your own source. All patterns here were written from scratch.

## Ignoring files

Put a `.codesentryignore` in the folder you scan, one glob per line (`#` for comments), e.g. `tests` or `build/**`.
CodeSentry also reads it automatically. Single lines can be silenced with `# codesentry:ignore[CS-XXX-000]`.

## Scanning a GitHub repository

```
codesentry https://github.com/owner/repo
```

Or pick "Scan GitHub repo" in the menu. CodeSentry makes a shallow clone into a temporary folder (needs `git`),
scans it and deletes it. A `/tree/<branch>` link scans that branch (or tag). Public repositories only; nothing from the repository is ever executed, and its
`.codesentryignore` is not applied. Use it to review code you are allowed to check and to report problems to the owner.

Add `--keep` to keep the downloaded copy. In the menu you choose whether to keep it, can show the last results again
(option 4) and delete downloaded repos one by one or all at once (option 6). Copies are stored in
`~/.codesentry/downloads`.

## Checking dependencies

`--deps` also checks pinned packages for known vulnerabilities, using [OSV.dev](https://osv.dev). It reads `package-lock.json`, `yarn.lock`, `poetry.lock` and `uv.lock` (the installed versions, transitive dependencies included), `requirements*.txt` (`name==1.2.3`) and, when there is no lock next to it, `package.json` (`^1.2.3` is read as 1.2.3). Specs without a pinned version (ranges, `latest`, git links) are listed in a warning:

```
codesentry . --deps
codesentry https://github.com/owner/repo --deps
```

Only package names and versions are sent, and only when you use `--deps` (the menu asks first, default yes). If OSV.dev can't be reached, the code scan still runs and a warning is printed.

## Git history

`--history` looks for secrets in the git history of a local repository: ones that were committed once and removed later are still in old commits. Each one is reported at the commit that added it, and needs to be revoked or rotated (deleting the line isn't enough). Secrets still present in the current files are left to the normal scan. `--exclude` and `.codesentryignore` apply. The menu asks when the folder is a git repository. A folder that came from someone else can bring its own git settings, and some of them name a program to run: CodeSentry switches those off (signature checks, file monitors, filters and the download of missing objects).

## Menu screens and mouse

Every menu action opens its own screen with a `CODESENTRY > TITLE` header and a way back, so messages never mix with the menu. In a terminal that supports it (Windows Terminal, PowerShell, most Linux/macOS terminals) you can click menu lines and buttons and use the mouse wheel to change page; keys work without pressing Enter (`1`-`6` in the menu, `N`/`P`/`H`/`M`/`L`/`A`/`S`/`B` in the results, `Esc` goes back). If the mouse isn't available the menu falls back to typing a choice and pressing Enter.

## HTML report and copying results

`codesentry . -f html -o report.html` writes a single self-contained page (dark theme, severity filter buttons, nothing loaded from the network; everything from the scanned code is escaped). Next to each finding it shows the right way to write that line, in the language of the file. In the menu, the results screen has `[R]eport HTML` (saves it and offers to open it in the browser) and `[C]opy` (copies the findings that are on screen, so a severity filter limits what is copied). Menu option 5, `Export last report`, offers HTML, JSON or the clipboard.

## Results screen

In the menu, a scan opens its own results screen: `N`/`P` change page (Enter = next), `H`/`M`/`L` filter by severity, `A` shows all, `S` saves JSON and `B` goes back to the menu. Option 3 reopens the last results.

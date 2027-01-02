# test_python_reader.py
# Python is read by its structure: what a name stands for, what a variable holds, where a call ends and
# what comes from a request. What is not Python for this version stays with the line rules.
import sys
import time
import warnings

import pytest

from codesentry import python_reader, scan_engine
from codesentry.scan_engine import scan_file


def _hits(tmp_path, code, name="a.py"):
    (tmp_path / name).write_text(code, encoding="utf-8")
    return [(h.line, h.rule_id, h.confidence) for h in scan_file(str(tmp_path / name))]


@pytest.mark.parametrize("code,expected", [
    # the name it was imported with
    ("from os import system as run\nrun('ls ' + x)\n", (2, "CS-INJ-002", "MEDIUM")),
    ("import subprocess as sp\nsp.getoutput(f'ls {x}')\n", (2, "CS-INJ-002", "MEDIUM")),
    ("from pickle import loads\nloads(data)\n", (2, "CS-DES-001", "MEDIUM")),
    ("import _pickle as p\np.Unpickler(f).load()\n", (2, "CS-DES-001", "MEDIUM")),
    ("import yaml as y\ny.load(f)\n", (2, "CS-DES-002", "MEDIUM")),
    ("from yaml import load, Loader\nload(f, Loader=Loader)\n", (2, "CS-DES-002", "MEDIUM")),
    ("from yaml import unsafe_load\nunsafe_load(f)\n", (2, "CS-DES-010", "MEDIUM")),
    ("from hashlib import md5\nmd5(x).hexdigest()\n", (2, "CS-CRY-001", "MEDIUM")),
    ("import hashlib\nhashlib.new('MD5', x)\n", (2, "CS-CRY-001", "MEDIUM")),
    ("from cryptography.hazmat.primitives import hashes\nkey.sign(data, hashes.SHA1())\n", (2, "CS-CRY-001", "MEDIUM")),
    ("import hashlib\nkdf = PBKDF2(password, digest=hashlib.sha1)\n", (2, "CS-CRY-001", "MEDIUM")),
    ("from flask import render_template_string as show\nshow(x)\n", (2, "CS-INJ-007", "MEDIUM")),
    ("from random import choice\ntoken = ''.join(choice('abc') for _ in range(9))\n", (2, "CS-CRY-003", "MEDIUM")),
    ("import six\nfrom six.moves import cPickle\ncPickle.loads(x)\n", (3, "CS-DES-001", "MEDIUM")),
    ("try:\n    import yaml\nexcept ImportError:\n    yaml = None\nyaml.load(f)\n", (5, "CS-DES-002", "MEDIUM")),
    ("yaml = None\ntry:\n    import yaml\nexcept ImportError:\n    pass\nyaml.load(f)\n", (6, "CS-DES-002", "MEDIUM")),
    ("import builtins\nbuiltins.exec(x)\n", (2, "CS-INJ-001", "MEDIUM")),
    # a call over several lines: where the text, or the option, is
    ("import subprocess\nsubprocess.run(\n    f'ls {x}',\n    shell=True,\n)\n", (4, "CS-INJ-003", "MEDIUM")),
    ("import subprocess\nsubprocess.run([\n    'bash', '-c',\n    'ls ' + x])\n", (2, "CS-INJ-003", "MEDIUM")),
    ("cur.execute(\n    'SELECT * FROM users '\n    'WHERE name = \"%s\"' % name)\n", (2, "CS-INJ-005", "MEDIUM")),
    ("cur.execute('''\n    SELECT *\n    FROM users\n    WHERE name = '{}'\n'''.format(name))\n", (1, "CS-INJ-005", "MEDIUM")),
    ("r.set_cookie('id', v, secure=True,\n             httponly=False)\n", (2, "CS-SES-002", "MEDIUM")),
    # a text put together in steps
    ("sql = 'SELECT * FROM t WHERE 1 = 1'\nif name:\n    sql += ' AND name = ' + name\n", (3, "CS-INJ-005", "MEDIUM")),
    ("QUERY = \"SELECT * FROM t WHERE id = '%s'\"\ndef get(id):\n    return db.execute(QUERY % id)\n", (3, "CS-INJ-005", "MEDIUM")),
    ("parts = ['DELETE FROM t']\nparts.append('WHERE id = ' + key)\ndb.execute(' '.join(parts))\n", (3, "CS-INJ-005", "MEDIUM")),
    ("sql = 'SELECT * FROM t WHERE id = ' + key\ndb.execute(sql + ' LIMIT 1')\n", (1, "CS-INJ-005", "MEDIUM")),  # once
    ("import os\ncmd = 'ls '\ncmd = cmd + folder\nos.system(cmd)\n", (4, "CS-INJ-002", "MEDIUM")),
    ("db.execute(f'SELECT * FROM {t}' + ' WHERE a = ' + x)\n", (1, "CS-INJ-005", "MEDIUM")),       # once, and the strongest
    ("f = '(uid=' + user\nf += ')'\nf = '(&' + f + '(a=b))'\n", (1, "CS-INJ-013", "MEDIUM")),
    ("def f(user):\n    conn.search(base, '(uid=' + user + ')')\n", (2, "CS-INJ-013", "MEDIUM")),
    ("def f(name):\n    q = \"//user[@name='\" + name + \"']\"\n    return tree.xpath(q)\n", (3, "CS-INJ-014", "MEDIUM")),
    ("class A:\n    sql = \"SELECT * FROM t WHERE id = '%s'\"\n    def f(self, x):\n        db.execute(self.sql % x)\n", (4, "CS-INJ-005", "MEDIUM")),
    ("class A:\n    sql = \"SELECT * FROM t WHERE id = '{}'\"\ndb.execute(A.sql.format(x))\n", (3, "CS-INJ-005", "MEDIUM")),
    ("import subprocess\nsubprocess.call('ls ' + x, shell=1)\n", (2, "CS-INJ-003", "MEDIUM")),
    # a random number that can be guessed, through other calls
    ("import random\ndef f(session):\n    session['session_id'] = str(random.getrandbits(64))\n", (3, "CS-CRY-003", "MEDIUM")),
    ("import random\ndef new_password(size):\n    return ''.join(random.choices('abc', k=size))\n", (3, "CS-CRY-003", "MEDIUM")),
    ("import random\nuser.password = hash_it(''.join(random.choice(x) for i in y))\n", (2, "CS-CRY-003", "MEDIUM")),
    ("import random\nr.set_cookie('id', str(random.random()))\n", (2, "CS-CRY-003", "MEDIUM")),
    # what always runs code is reported with a fixed text too, with less confidence
    ("exec('import this')\n", (1, "CS-INJ-001", "LOW")),
    ("with open('cfg.py') as f:\n    exec(f.read())\n", (2, "CS-INJ-001", "LOW")),
    ("import pickle\npickle.load(open(path, 'rb'))\n", (2, "CS-DES-001", "MEDIUM")),
    # the name of a table cannot be a parameter of the query
    ("db.execute('SELECT * FROM ' + table)\n", (1, "CS-INJ-005", "LOW")),
    ("db.execute(f'INSERT INTO {schema}.{table} (a, b) VALUES (?, ?)', row)\n", (1, "CS-INJ-005", "LOW")),
    ("db.execute(f'SELECT * FROM {table} WHERE a = {a}')\n", (1, "CS-INJ-005", "MEDIUM")),
])
def test_found(tmp_path, code, expected):
    assert _hits(tmp_path, code) == [expected]


@pytest.mark.parametrize("code", [
    # words that are not code
    '"""Never use eval(x), os.system(cmd) or yaml.load(f)."""\nimport os\n',
    'def f(x):\n    """Runs exec(x).\n\n    subprocess.run(x, shell=True)\n    """\n    return x\n',
    "'''\neval(x)\n'''\n",                                                          # code put out of use
    "print('do not call eval(x)')\n",
    "BAD = re.compile(r'(?:eval|exec)\\(')\nRULES = ['yaml.load(x)', 'shell=True']\n",
    "log.info('INSERT INTO %s: %d rows' % (table, n))\n",
    "raise ValueError('cannot DELETE FROM %s' % table)\n",
    "print('please select a file from %s' % folder)\nmsg = 'Could not select a file from {}'.format(folder)\n",
    # the same name for something else
    "model.eval()\ndf.eval('a + b')\nself.exec(x)\nredis.eval(script)\n",
    "def eval(x):\n    return parse(x)\neval(x)\n",
    "from .tools import exec, loads\nexec(x)\nloads(x)\n",
    "from json import loads\nloads(x)\n",
    "from .pages import redirect, render_template_string\nfrom flask import request\nredirect(request.args['u'])\nrender_template_string(x)\n",
    "from ruamel.yaml import YAML\nyaml = YAML()\nyaml.load(f)\n",
    "class Net:\n    def system(self, x):\n        return self.system(x) or self.yaml.load(x)\n",
    "html = '<SELECT name=\"' + name + '\">'\nsql = prefix + ' DELETE FROM t WHERE id = 1'\n",
    # fixed texts
    "import os, subprocess\nos.system('clear')\nsubprocess.run('ls | wc -l', shell=True)\n",
    "import subprocess\nCMD = 'git log'\ncmd = CMD + ' | head'\nsubprocess.call(cmd, shell=True)\n",
    "import os\nfolder = '/a' if x else '/b'\nos.system('ls {}'.format(folder))\n",
    "import os\nclass A:\n    cmd = 'ls'\n    def f(self):\n        os.system(self.cmd)\nos.system(A.cmd)\n",
    "import os\nn = int(x)\nos.system('sleep %d; kill %s' % (x, n))\nos.system(f'sleep {n} {x:d} {len(x)}')\n",
    "import os\nos.system('sleep {:d} {:.2f}'.format(x, y))\ndef f(n: int, m: Optional[float] = None):\n    os.system(f'sleep {n} {m}')\n",
    "import os\nif (cmd := 'ls'):\n    os.system(cmd)\n",
    "import os, shlex\nos.system('ls ' + shlex.quote(x))\n",
    "import subprocess\nsubprocess.run(['bash', '-c', 'echo hi'])\nsubprocess.run(['ls', x])\nsubprocess.run(x, shell=False)\n",
    "from flask import render_template_string\nPAGE = '<p>{{ x }}</p>'\nrender_template_string(PAGE, x=x)\n",
    "db.execute('DELETE FROM ' + TABLE + ' WHERE id = ?', (x,))\ndb.execute('DELETE FROM %s WHERE id = ?' % config.TABLE, (x,))\n",
    "db.execute('CREATE TABLE ' + table + ' (id INT)')\ndb.execute(f'DROP TABLE IF EXISTS {table}')\n",
    # values given apart
    "cur.execute('SELECT * FROM t WHERE a = %s', (x,))\ncur.execute('UPDATE t SET a = %(a)s', {'a': x})\n",
    "cur.execute('SELECT * FROM t WHERE a IN (%s)' % ', '.join('?' for _ in x), x)\n",
    "cur.execute('SELECT * FROM t WHERE a IN (' + ','.join(['%s'] * len(x)) + ')', x)\n",
    "cur.execute(\"SELECT * FROM t WHERE a = '\" + x.replace(\"'\", \"''\") + \"'\")\n",
    "if \"'\" in name:\n    raise ValueError(name)\ndb.execute(\"SELECT * FROM t WHERE a = '\" + name + \"'\")\n",
    "db.execute('SELECT * FROM ' + quote_name(t) + ' WHERE a = ' + db.escape(x))\n",
    "tree.xpath('//user')\ntree.xpath('//user[@name=$name]', name=x)\ntree.xpath(f'//{tag}')\nself.xpath(x)\n",
    # safe ways
    "import yaml\nfrom yaml import SafeLoader as L\nyaml.load(f, Loader=yaml.CSafeLoader)\nyaml.load(f, L)\nyaml.safe_load(f)\n",
    "import yaml\nclass Loader(yaml.SafeLoader):\n    pass\nyaml.load(f, Loader=Loader)\n",
    "import yaml\nyaml.load(\n    f,\n    Loader=yaml.SafeLoader,\n)\n",
    "import hashlib\nhashlib.md5(x, usedforsecurity=False)\nhashlib.new('sha1', x,\n            usedforsecurity=False)\n",
    "import hashlib, hmac\nhmac.new(key, msg, hashlib.sha1).hexdigest()\nhashlib.sha256(x)\nhashlib.new(name, x)\n",
    "import functools, hashlib\nmd5 = functools.partial(hashlib.md5, usedforsecurity=False)\n",
    "import random, secrets\ntoken = secrets.token_hex()\npassword = random.SystemRandom().choice(words)\ncolor = random.choice(colors)\n",
    "try:\n    from secrets import choice\nexcept ImportError:\n    from random import choice\ntoken = choice(words)\n",
    "import random\nnum_tokens = random.randint(1, 9)\ntoken_type = random.choice(types)\npadding = random.random()\n",
    "import random\nnext_token = random.choice(words)\nmask_token = pad_token = random.choice(words)\nmax_token = random.random()\n",
    "r.set_cookie('id', v, secure=True, httponly=True)\nr.set_cookie('lang', v)\n",
])
def test_not_found(tmp_path, code):
    assert _hits(tmp_path, code) == []


FLASK = "from flask import Flask, request, redirect, send_file, make_response, url_for\nimport os, subprocess\n"


@pytest.mark.parametrize("code,expected", [
    # in the same line, through variables, and through what only changes the form of a value
    (FLASK + "os.system('ping ' + request.args['ip'])\n", (3, "CS-INJ-002", "HIGH")),
    (FLASK + "ip = request.args.get('ip', '')\ncmd = 'ping ' + ip.strip()\nsubprocess.run(cmd, shell=True)\n", (5, "CS-INJ-003", "HIGH")),
    (FLASK + "name = request.form['name']\ndb.execute(f\"SELECT * FROM t WHERE name = '{name}'\")\n", (4, "CS-INJ-005", "HIGH")),
    (FLASK + "col = request.args['sort']\ndb.execute('SELECT * FROM t ORDER BY ' + col)\n", (4, "CS-INJ-005", "HIGH")),
    (FLASK + "db.execute('DROP TABLE ' + request.args['t'])\n", (3, "CS-INJ-005", "HIGH")),
    (FLASK + "name = os.path.join(FOLDER, request.args['f'])\nwith open(name) as f:\n    pass\n", (4, "CS-PTH-001", "HIGH")),
    (FLASK + "import pathlib\np = pathlib.Path(FOLDER) / request.args['f']\np.read_text()\n", (5, "CS-PTH-001", "HIGH")),
    (FLASK + "f = request.files['f']\nf.save(os.path.join(UPLOADS, f.filename))\n", (4, "CS-UPL-001", "HIGH")),
    (FLASK + "import requests\nurl = request.json['url']\nrequests.post(url, json={})\n", (5, "CS-SSR-001", "HIGH")),
    (FLASK + "return_to = request.args.get('next') or url_for('home')\nredirect(return_to)\n", (4, "CS-RED-002", "HIGH")),
    (FLASK + "html = '<h1>' + request.args['q'] + '</h1>'\nmake_response(html)\n", (4, "CS-XSS-006", "HIGH")),
    (FLASK + "import jinja2\njinja2.Template(request.form['t']).render()\n", (4, "CS-INJ-007", "HIGH")),
    # found in a loop that stops, or in one of two ways
    (FLASK + "name = ''\nfor k in request.form:\n    if k.endswith('x'):\n        name = k\n        break\nopen(name)\n", (8, "CS-PTH-001", "HIGH")),
    (FLASK + "if x:\n    u = '/'\nelse:\n    u = request.args['u']\nredirect(u)\n", (7, "CS-RED-002", "HIGH")),
    (FLASK + "try:\n    u = request.args['u']\nexcept KeyError:\n    u = '/'\nredirect(u)\n", (7, "CS-RED-002", "HIGH")),
    # kept in something else
    (FLASK + "d = {'cmd': request.args['c']}\nos.system(d['cmd'])\n", (4, "CS-INJ-002", "HIGH")),
    (FLASK + "d = {}\nd['cmd'] = request.args['c']\nos.system(d['cmd'])\n", (5, "CS-INJ-002", "HIGH")),
    (FLASK + "d = {}\nd[k] = request.args['c']\nos.system(d[j])\n", (5, "CS-INJ-002", "HIGH")),
    (FLASK + "a, b = 'ls', request.args['c']\nos.system(a)\nos.system(b)\n", (5, "CS-INJ-002", "HIGH")),
    # other frameworks
    ("from django.http import HttpResponse\ndef view(request):\n    return HttpResponse('<p>' + request.GET['q'])\n", (3, "CS-XSS-006", "HIGH")),
    ("class View:\n    def get(self, request):\n        return open('/f/' + self.request.GET.get('name'))\n", (3, "CS-PTH-001", "HIGH")),
    ("class H(RequestHandler):\n    def get(self):\n        self.redirect(self.get_argument('next'))\n", (3, "CS-RED-002", "HIGH")),
    ("import os\ndef handler(event, context):\n    os.system('ls ' + event['folder'])\n", (3, "CS-INJ-002", "HIGH")),
    # a parameter of the address
    ("from flask import send_file\n@app.route('/f/<path:name>')\ndef f(name):\n    return send_file('/data/' + name)\n", (4, "CS-PTH-001", "HIGH")),
    ("from fastapi import FastAPI\n@app.get('/f/{name}')\nasync def f(name: str):\n    return open('/data/' + name)\n", (4, "CS-PTH-001", "HIGH")),
    ("from fastapi import FastAPI\nimport os\n@app.get('/f')\ndef f(q: Optional[str] = None):\n    os.popen('ls ' + q)\n", (5, "CS-INJ-002", "HIGH")),
    ("import flask\n@app.route('/hi/<name>')\ndef hi(name):\n    return f'<h1>Hello {name}</h1>', 200\n", (4, "CS-XSS-006", "HIGH")),
])
def test_data_from_a_request_is_followed(tmp_path, code, expected):
    assert _hits(tmp_path, code) == [expected]


@pytest.mark.parametrize("code", [
    FLASK + "n = int(request.args['n'])\nos.system('sleep ' + str(n))\nopen('/f/%d' % n)\n",
    FLASK + "n = request.args.get('n', 1, type=int)\nos.system(f'sleep {n}')\n",
    FLASK + "redirect('/user/' + request.args['id'])\nredirect('https://a.org/?q=' + request.args['q'])\nredirect(request.url)\n",
    FLASK + "redirect(request.referrer or '/')\nredirect(request.headers.get('Referer'))\nredirect(request.META['HTTP_REFERER'])\n",     # the browser fills it in
    FLASK + "if x:\n    u = request.args['u']\n    raise ValueError(u)\nelse:\n    u = '/'\nredirect(u)\n",
    FLASK + "u = '/'\nif x:\n    u = request.args['u']\n    abort(404)\nredirect(u)\n",
    FLASK + "import requests\nrequests.get('https://api.org/users/' + request.args['id'])\nrequests.get(API + request.args['id'])\n",
    FLASK + "from werkzeug.utils import secure_filename\nopen(os.path.join(F, secure_filename(request.args['f'])))\n",
    FLASK + "from markupsafe import escape\nmake_response('<p>' + escape(request.args['q']))\n",
    FLASK + "make_response('<p>' + request.args['q'].replace('<', '&lt;'))\n",
    FLASK + "r = make_response(('ok', {'X-Id': 'a' + request.args['id']}))\n",
    "from django.http import HttpResponse\ndef v(request):\n    return HttpResponse('a,' + request.GET['q'], content_type='text/csv')\n",
    "from fastapi import FastAPI\n@app.get('/f/{n}')\ndef f(n: int, db = Depends(get_db)):\n    return open(f'/data/{n}{db}')\n",
    "import flask\n@app.route('/f/<int:n>')\ndef f(n):\n    return f'<p>{n}</p>'\n",
    "import flask\n@app.route('/f')\ndef f():\n    return {'a': flask.request.args['a']}\n",                            # goes out as JSON
    "def f(request):\n    open('x')\n    return 'x' + request.POST['y']\n",                                          # not a page
    "from fastapi import FastAPI, Response\n@app.get('/f/{name}')\ndef f(name: str):\n    return 'x' + name\n",      # JSON too
    # somebody looked at it: no longer for sure, and these rules are only for what is
    FLASK + "name = request.args['f']\nif name not in ALLOWED:\n    abort(404)\nopen(name)\n",
    FLASK + "name = request.args['f']\nif '..' in name or name.startswith('/'):\n    raise ValueError\nopen(name)\n",
    FLASK + "u = request.args.get('next')\nif not is_safe_url(u):\n    u = '/'\nredirect(u)\n",
    FLASK + "if is_safe_url(request.args['next']):\n    redirect(request.args['next'])\n",
    FLASK + "import requests\nif request.args['f'] in ALLOWED:\n    open(request.args['f'])\n    requests.get(request.args['f'])\n",
    FLASK + "from urllib.parse import urlparse\nu = request.args.get('next')\nif not u or urlparse(u).netloc != '':\n    u = '/'\nredirect(u)\n",
    FLASK + "from urllib.parse import urlparse\nu = request.args['next']\np = urlparse(u)\nif p.netloc:\n    abort(400)\nredirect(u)\n",
    FLASK + "p = os.path.realpath(os.path.join(F, request.args['f']))\nassert p.startswith(F)\nopen(p)\n",
])
def test_request_data_that_does_no_harm(tmp_path, code):
    assert _hits(tmp_path, code) == []


def test_a_check_leaves_less_confidence(tmp_path):
    code = FLASK + "c = request.args['c']\nos.system(c)\nif valid(c):\n    os.system(c)\n"
    assert _hits(tmp_path, code) == [(4, "CS-INJ-002", "HIGH"), (6, "CS-INJ-002", "MEDIUM")]


def test_what_is_assigned_in_a_function_stays_there(tmp_path):
    code = FLASK + "def a():\n    cmd = request.args['c']\ndef b():\n    os.system(cmd)\ncmd = 'ls'\nos.system(cmd)\n"
    assert _hits(tmp_path, code) == [(6, "CS-INJ-002", "MEDIUM")]


@pytest.mark.parametrize("code", [
    "print 'hi'\neval(x)\n",                            # Python 2
    "{% if x %}\nimport os\n{% endif %}\neval(x)\n",    # a template
    "def f(:\n    pass\neval(x)\n",
    "x = '\0'\neval(x)\n",
])
def test_what_is_not_python_stays_with_the_line_rules(tmp_path, code):
    assert python_reader.read_python(code) is None
    assert (code[:code.index("eval")].count("\n") + 1, "CS-INJ-001", "MEDIUM") in _hits(tmp_path, code)


def test_a_problem_in_the_reader_does_not_stop_the_scan(tmp_path, monkeypatch):
    def broken(*_):
        raise KeyError("x")
    monkeypatch.setattr(python_reader._Reader, "visit_Call", broken)
    assert _hits(tmp_path, "eval(x)\n") == [(1, "CS-INJ-001", "MEDIUM")]


def test_the_code_that_is_read_gives_no_warnings():
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        assert python_reader.read_python("x = '\\d'\nif x is 1: eval(x)\n").hits


def test_line_and_column(tmp_path):
    (tmp_path / "a.py").write_text("\ufefffrom os import system as run\nx = 1\x0c\nr = {'ação 🙂': run(y)}\n", encoding="utf-8")
    hit, = scan_file(str(tmp_path / "a.py"))
    assert (hit.line, hit.column) == (3, len("r = {'ação 🙂': ") + 1)


def test_comments_can_ignore_what_the_reader_found(tmp_path):
    code = "from os import system as run\nrun(x)  # codesentry:ignore[CS-INJ-002] x is ours\nrun(x)\n"
    assert _hits(tmp_path, code) == [(3, "CS-INJ-002", "MEDIUM")]


def test_a_secret_next_to_it_is_still_found_and_hidden(tmp_path):
    (tmp_path / "a.py").write_text("from os import system as run\nrun('x ' + p); password = 'Xk9mQ2pLw8'\n")
    hits = scan_file(str(tmp_path / "a.py"))
    assert {h.rule_id for h in hits} == {"CS-INJ-002", "CS-SEC-007"}
    assert all("Xk9mQ2pLw8" not in h.snippet for h in hits)


def test_secrets_in_docstrings_and_other_rules_still_count(tmp_path):
    code = '"""Example:\n    password = "Xk9mQ2pLw8"\n    app.run(debug=True)\n"""\nimport hashlib\napp.run(debug=True)\n'
    found = _hits(tmp_path, code)
    assert [(n, r) for n, r, _ in found if r.startswith("CS-SEC")] == [(2, "CS-SEC-007")]
    assert [n for n, r, _ in found if not r.startswith("CS-SEC")] == [6]        # not the one in the docstring


HOSTILE = {
    "sum": "x = " + " + ".join(["a"] * 30_000) + "\neval(x)\n",
    "nested calls": "eval(" * 5_000 + ")" * 5_000,
    "nested lists": "eval(x)\ny = " + "[" * 50_000,
    "nested functions": "".join(" " * i + "def f():\n" for i in range(95)) + " " * 95 + "eval(x)\n",
    "elif": "if a: pass\n" + "elif is_safe(b): eval(b)\n" * 8_000,
    "text that grows": "import os\ns = 'x'\n" + "s = s + s\n" * 400 + "os.system(s + y)\n",
    "list that grows": "import os\ns = []\n" + "s.append(s)\ns += s\n" * 3_000 + "os.system(s[0] + y)\n",
    "sql that grows": "sql = 'SELECT a FROM b WHERE c = '\n" + "sql += ' OR d = ' + x\n" * 20_000,
    "formats": "eval('" + "{} " * 20_000 + "'.format(" + "x, " * 20_000 + "))\n",
    "percents": "eval('" + "%s " * 20_000 + "' % (" + "x, " * 20_000 + "))\n",
    "checks": "if " + " or ".join(["is_safe(f(a, b, c))"] * 15_000) + ": eval(x)\n",
    "checks in checks": "if " + "is_safe(" * 150 + "a, " * 30_000 + ")" * 150 + ": eval(x)\n",
    "attributes": "eval(a" + ".b" * 20_000 + ")\n",
    "one name many times": "import os\n" + "a = b = c = d = e = f = x\n" * 20_000 + "os.system(a)\n",
    "names of a table": "db.execute('SELECT a FROM " + "b, " * 30_000 + "' + x)\n",
    "spaces": "db.execute('SELECT a FROM " + " " * 300_000 + "' + x)\n",
    "ldap": "eval('" + "(uid=" * 60_000 + "' + x)\n",
    "a shell": "import subprocess\nsubprocess.run(['sh', '-c', " + "'a', " * 30_000 + "x])\n",
}


@pytest.mark.parametrize("name", HOSTILE)
def test_a_file_made_to_take_long(tmp_path, name):
    start = time.perf_counter()
    hits = _hits(tmp_path, HOSTILE[name])
    assert time.perf_counter() - start < 5
    assert bool(hits) != (name in ("sql that grows", "a shell"))    # given up; an argument of the script, not the script


def test_a_chain_that_python_3_10_cannot_read_is_left_alone(monkeypatch):
    chain = "x = " + " + ".join(["a"] * 30_000) + "\neval(x)\n"
    monkeypatch.setattr(sys, "version_info", (3, 10, 12))
    monkeypatch.setattr(python_reader.ast, "parse", lambda text: pytest.fail("Python 3.10 would stop here"))
    assert python_reader.read_python(chain) is None


def test_a_file_with_too_many_parts_stays_with_the_line_rules(tmp_path, monkeypatch):
    monkeypatch.setattr(python_reader.ast, "parse", lambda text: pytest.fail("it would take hundreds of MB"))
    assert (1, "CS-INJ-001", "MEDIUM") in _hits(tmp_path, "eval(x)\n" + "a;" * 400_000)


def test_files_with_nothing_to_look_for_are_not_read(monkeypatch):
    monkeypatch.setattr(python_reader.ast, "parse", lambda text: pytest.fail("read"))
    assert not python_reader.read_python("import json\n\n\ndef f(request):\n    return json.dumps(request.user.name)\n").hits


def test_every_rule_of_the_reader_is_a_rule():
    ids = {r.id for r in scan_engine.RULES}
    assert python_reader.RULES <= ids
    told = {rule for rule, _ in python_reader._RUNS.values()} | set(python_reader._WITH_REQUEST.values())
    assert told <= ids

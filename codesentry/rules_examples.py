# rules_examples.py
# For each rule, a line that it must report and the same thing done the right way, which no rule may
# report. tests/test_rule_examples.py checks every pair, and a rule without one fails there. The HTML
# report and SARIF show the second line, in the language of the file.

from typing import Dict, Tuple

# A language stands for the ones that are written like it.
_FAMILY = {
    ".ts": ".js", ".jsx": ".js", ".tsx": ".js", ".vue": ".js", ".svelte": ".js", ".html": ".js", ".ejs": ".js",
    ".jsp": ".java", ".erb": ".rb", ".cshtml": ".cs", ".aspx": ".cs", ".yaml": ".yml", ".xml": ".config",
    ".cpp": ".c", ".cc": ".c", ".h": ".c", ".hpp": ".c",
}

# rule -> {language: (what it reports, the right way)}
EXAMPLES: Dict[str, Dict[str, Tuple[str, str]]] = {
    # ------------------------------------------------------------ injection
    "CS-INJ-001": {".py": ("value = eval(text)", "value = ast.literal_eval(text)"),
                   ".js": ("const data = eval(text)", "const data = JSON.parse(text)"),
                   ".php": ("eval($code);", "$data = json_decode($text, true);")},
    "CS-INJ-002": {".py": ('os.system("ping " + host)', 'subprocess.run(["ping", host], check=True)')},
    "CS-INJ-003": {".py": ('subprocess.run("ls " + folder, shell=True)', 'subprocess.run(["ls", folder], check=True)')},
    "CS-INJ-004": {".java": ('Runtime.getRuntime().exec("ping " + host);', 'new ProcessBuilder("ping", host).start();')},
    "CS-INJ-005": {
        ".py": ('cur.execute("SELECT * FROM users WHERE id = " + user_id)',
                'cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))'),
        ".js": ('db.query("SELECT * FROM users WHERE id = " + id)', 'db.query("SELECT * FROM users WHERE id = ?", [id])'),
        ".java": ('stmt.executeQuery("SELECT * FROM users WHERE id = " + id);',
                  'conn.prepareStatement("SELECT * FROM users WHERE id = ?");'),
        ".cs": ('cmd.CommandText = "SELECT * FROM Users WHERE Id = " + id;',
                'cmd.CommandText = "SELECT * FROM Users WHERE Id = @id";'),
        ".go": ('db.Query("SELECT * FROM users WHERE id = " + id)', 'db.Query("SELECT * FROM users WHERE id = $1", id)')},
    "CS-INJ-006": {".js": ("box.innerHTML = name", "box.textContent = name")},
    "CS-INJ-007": {".py": ('render_template_string(request.args["page"])',
                           'render_template("page.html", name=request.args["name"])')},
    "CS-INJ-008": {".js": ("ejs.render(req.query.page)", 'res.render("page", { name: req.query.name })')},
    "CS-INJ-009": {".js": ('child_process.exec("ls " + folder)', 'child_process.execFile("ls", [folder])')},
    "CS-INJ-010": {".php": ("system('ping ' . $_GET['host']);", "$ip = filter_var($_GET['host'], FILTER_VALIDATE_IP);")},
    "CS-INJ-011": {".js": ("db.users.find({ $where: 'this.age > ' + age })", "db.users.find({ age: { $gt: Number(age) } })")},
    "CS-INJ-012": {".js": ("User.findOne(req.body)", "User.findOne({ name: String(req.body.name) })")},
    "CS-INJ-013": {".py": ('query = f"(uid={user})"', 'query = filter_format("(uid=%s)", [user])')},
    "CS-INJ-014": {".py": ("tree.xpath(\"//user[@name='\" + name + \"']\")", 'tree.xpath("//user[@name=$name]", name=name)')},
    "CS-INJ-015": {".py": ("exec(completion.choices[0].text)", "plan = json.loads(completion.choices[0].text)")},
    "CS-INJ-016": {".php": ('$db->query("SELECT * FROM users WHERE id = $id");',
                            '$stmt = $db->prepare("SELECT * FROM users WHERE id = ?");'),
                   ".js": ("db.query(`SELECT * FROM users WHERE id = ${id}`)", 'db.query("SELECT * FROM users WHERE id = ?", [id])'),
                   ".rb": ('User.find_by_sql("SELECT * FROM users WHERE id = #{id}")', "User.where(id: id)")},
    # ------------------------------------------------------------ files and requests
    "CS-LFI-001": {".php": ("include($_GET['page'] . '.php');", "$file = PAGES[$_GET['page']] ?? 'home.php';")},
    "CS-XSS-006": {".py": ('make_response("<h1>Hello " + request.args["name"] + "</h1>")', 'render_template("hello.html", name=request.args["name"])')},
    "CS-PTH-001": {".py": ('send_file(request.args["name"])', "send_from_directory(UPLOADS, secure_filename(name))")},
    "CS-PTH-002": {".php": ("unlink('files/' . $_POST['name']);", "unlink('files/' . basename($name));")},
    "CS-UPL-001": {".py": ("file.save(os.path.join(UPLOADS, file.filename))", 'file.save(os.path.join(UPLOADS, f"{uuid4()}.png"))')},
    "CS-SSR-001": {".py": ('requests.get(request.args["url"])', "requests.get(FEEDS[name])")},
    "CS-SSR-002": {".php": ("$page = file_get_contents($_GET['url']);", "$page = file_get_contents(FEEDS[$name]);")},
    "CS-RED-001": {".js": ("location.href = new URLSearchParams(location.search).get('next')", "location.href = PAGES[next] || '/home'")},
    "CS-RED-002": {".py": ('return redirect(request.args["next"])', 'return redirect(url_for("home"))')},
    # ------------------------------------------------------------ browser
    "CS-XSS-001": {".js": ("<div dangerouslySetInnerHTML={{ __html: text }} />", "<div>{text}</div>")},
    "CS-XSS-002": {".js": ('<p v-html="text"></p>', "<p>{{ text }}</p>")},
    "CS-XSS-003": {".js": ("list.insertAdjacentHTML('beforeend', name)", "item.textContent = name")},
    "CS-XSS-004": {".js": ("frame.contentWindow.postMessage(data, '*')", "frame.contentWindow.postMessage(data, 'https://app.example.com')")},
    "CS-XSS-005": {".js": ("window.addEventListener('message', onMessage)", "if (event.origin !== 'https://app.example.com') return")},
    "CS-PRO-001": {".js": ("_.merge(settings, req.body)", "settings.theme = String(req.body.theme)")},
    "CS-LLM-001": {".js": ("new OpenAI({ dangerouslyAllowBrowser: true })", "await fetch('/api/chat', { method: 'POST', body })")},
    "CS-PUB-001": {".js": ("createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY)",
                           "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY)"),
                   ".env": ("VITE_OPENAI_API_KEY=", "OPENAI_API_KEY=")},
    # ------------------------------------------------------------ web configuration
    "CS-CSR-001": {".py": ("@csrf_exempt", "@csrf_protect")},
    "CS-COR-001": {".py": ('resp.headers["Access-Control-Allow-Origin"] = request.headers["Origin"]',
                           'resp.headers["Access-Control-Allow-Origin"] = "https://app.example.com"')},
    "CS-COR-002": {".js": ("cors({ origin: true, credentials: true })", "cors({ origin: 'https://app.example.com', credentials: true })")},
    "CS-COR-003": {".py": ('allow_origins=["*"]', 'allow_origins=["https://app.example.com"]')},
    "CS-HST-001": {".py": ('link = "https://" + request.META["HTTP_HOST"] + path', "link = settings.BASE_URL + path")},
    "CS-SES-001": {".py": ("SESSION_COOKIE_SECURE = False", "SESSION_COOKIE_SECURE = True")},
    "CS-SES-002": {".js": ("res.cookie('sid', id, { httpOnly: false })", "res.cookie('sid', id, { httpOnly: true, secure: true })"),
                   ".java": ("cookie.setSecure(false);", "cookie.setSecure(true);"),
                   ".py": ('resp.set_cookie("sid", sid, secure=False)', 'resp.set_cookie("sid", sid, secure=True, httponly=True)')},
    "CS-GQL-001": {".js": ("new ApolloServer({ introspection: true })", "new ApolloServer({ introspection: false })")},
    "CS-CFG-001": {".py": ("DEBUG = True", 'DEBUG = os.environ.get("DEBUG") == "1"'), ".yml": ("debug: true", "debug: false")},
    "CS-CFG-002": {".py": ('app.run(host="0.0.0.0")', 'app.run(host="127.0.0.1")'), ".yml": ("host: 0.0.0.0", "host: 127.0.0.1")},
    "CS-CFG-003": {".js": ("app.set('trust proxy', true)", "app.set('trust proxy', 1)")},
    "CS-CFG-004": {".py": ('ALLOWED_HOSTS = ["*"]', 'ALLOWED_HOSTS = ["app.example.com"]')},
    "CS-CFG-005": {".properties": ("management.endpoints.web.exposure.include=*", "management.endpoints.web.exposure.include=health,info")},
    "CS-CFG-006": {".yml": ('include: "*"', "include: health,info")},
    "CS-CFG-007": {".properties": ("spring.h2.console.enabled=true", "spring.h2.console.enabled=false")},
    "CS-CFG-008": {".env": ("APP_DEBUG=true", "APP_DEBUG=false")},
    "CS-CFG-009": {".ini": ("allow_url_include = On", "allow_url_include = Off")},
    "CS-CFG-010": {".config": ('<compilation debug="true" />', '<compilation debug="false" />')},
    # ------------------------------------------------------------ tokens, encryption, TLS
    "CS-JWT-001": {".py": ('jwt.decode(token, options={"verify_signature": False})', 'jwt.decode(token, key, algorithms=["HS256"])'),
                   ".js": ("jwt.verify(token, key, { algorithms: ['none'] })", "jwt.verify(token, key, { algorithms: ['HS256'] })")},
    "CS-JWT-002": {".js": ("jwt.verify(token, key, { ignoreExpiration: true })", "jwt.verify(token, key, { algorithms: ['HS256'] })")},
    "CS-JWT-003": {".js": ("const user = jwt.decode(token)", "const user = jwt.verify(token, key)")},
    "CS-CRY-001": {".py": ("digest = hashlib.md5(data).hexdigest()", "digest = hashlib.sha256(data).hexdigest()"),
                   ".java": ('MessageDigest.getInstance("MD5");', 'MessageDigest.getInstance("SHA-256");')},
    "CS-CRY-002": {".py": ("requests.get(url, verify=False)", 'requests.get(url, verify="/etc/ssl/company-ca.pem")'),
                   ".js": ("new https.Agent({ rejectUnauthorized: false })", "new https.Agent({ ca: fs.readFileSync('company-ca.pem') })"),
                   ".go": ("&tls.Config{InsecureSkipVerify: true}", "&tls.Config{RootCAs: pool}")},
    "CS-CRY-003": {".py": ("token = str(random.random())", "token = secrets.token_urlsafe(32)")},
    "CS-CRY-004": {".py": ("AES.new(key, AES.MODE_ECB)", "AES.new(key, AES.MODE_GCM)"),
                   ".java": ('Cipher.getInstance("AES");', 'Cipher.getInstance("AES/GCM/NoPadding");')},
    "CS-CRY-005": {".py": ("DES.new(key, DES.MODE_CBC, iv)", "AES.new(key, AES.MODE_GCM)"),
                   ".java": ('KeyGenerator.getInstance("DES");', 'KeyGenerator.getInstance("AES");'),
                   ".js": ("crypto.createCipheriv('des-ede3-cbc', key, iv)", "crypto.createCipheriv('aes-256-gcm', key, iv)")},
    "CS-CRY-006": {".js": ("crypto.createCipher('aes-256-cbc', password)", "crypto.createCipheriv('aes-256-gcm', key, crypto.randomBytes(12))")},
    "CS-CRY-007": {".py": ("hashlib.sha256(password.encode()).hexdigest()", "bcrypt.hashpw(password.encode(), bcrypt.gensalt())"),
                   ".js": ("crypto.createHash('sha256').update(password)", "await bcrypt.hash(password, 12)"),
                   ".php": ("$hash = md5($password);", "$hash = password_hash($password, PASSWORD_DEFAULT);")},
    "CS-CRY-008": {".js": ("const token = Math.random().toString(36)", "const token = crypto.randomBytes(32).toString('hex')"),
                   ".php": ("$token = mt_rand();", "$token = bin2hex(random_bytes(32));"),
                   ".java": ("long token = new Random().nextLong();", "new SecureRandom().nextBytes(token);")},
    "CS-CRY-009": {".java": ("int code = new Random().nextInt(1000000);", "int code = new SecureRandom().nextInt(1000000);")},
    "CS-TLS-001": {".py": ("context = ssl._create_unverified_context()", 'context = ssl.create_default_context(cafile="company-ca.pem")'),
                   ".php": ("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "curl_setopt($ch, CURLOPT_CAINFO, '/etc/ssl/company-ca.pem');")},
    # ------------------------------------------------------------ deserialization and XML
    "CS-DES-001": {".py": ("user = pickle.loads(data)", "user = json.loads(data)")},
    "CS-DES-002": {".py": ("conf = yaml.load(text)", "conf = yaml.safe_load(text)")},
    "CS-DES-003": {".php": ("$cart = unserialize($_COOKIE['cart']);", "$cart = json_decode($_COOKIE['cart'], true);")},
    "CS-DES-004": {".php": ("$cart = unserialize($data);", "$cart = unserialize($data, ['allowed_classes' => false]);")},
    "CS-DES-005": {".java": ("mapper.enableDefaultTyping();", "mapper.readValue(json, User.class);")},
    "CS-DES-006": {".java": ("Object user = new ObjectInputStream(stream).readObject();", "User user = mapper.readValue(stream, User.class);")},
    "CS-DES-007": {".cs": ("var user = new BinaryFormatter().Deserialize(stream);", "var user = JsonSerializer.Deserialize<User>(stream);")},
    "CS-DES-008": {".config": ('<pages enableViewStateMac="false" />', '<pages enableViewStateMac="true" viewStateEncryptionMode="Always" />')},
    "CS-DES-009": {".rb": ("user = Marshal.load(data)", "user = JSON.parse(data)")},
    "CS-DES-010": {".py": ("conf = yaml.unsafe_load(text)", "conf = yaml.safe_load(text)")},
    "CS-DES-011": {".js": ("const user = require('node-serialize').unserialize(text)", "const user = JSON.parse(text)")},
    "CS-XXE-001": {".py": ("parser = etree.XMLParser(resolve_entities=True)", "parser = etree.XMLParser(resolve_entities=False)"),
                   ".php": ("$xml->loadXML($text, LIBXML_NOENT);", "$xml->loadXML($text);")},
    "CS-XXE-002": {".java": ("DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();",
                             'factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);')},
    # ------------------------------------------------------------ memory
    "CS-MEM-001": {".c": ("strcpy(name, input);", 'snprintf(name, sizeof name, "%s", input);')},
    # ------------------------------------------------------------ CI
    "CS-CI-001": {".yml": ('- run: echo "${{ github.event.issue.title }}"', '- run: echo "$TITLE"  # set TITLE in env:')},
    "CS-CI-002": {".yml": ("text: ${{ github.event.issue.title }}", 'text: "New issue"')},
    "CS-CI-003": {".yml": ("on: pull_request_target", "on: pull_request")},
    "CS-CI-004": {".yml": ("ref: ${{ github.event.pull_request.head.sha }}", "ref: ${{ github.sha }}")},
    "CS-CI-005": {".yml": ("permissions: write-all", "permissions: { contents: read }")},
    "CS-CI-006": {".yml": ("- uses: owner/action@main", "- uses: owner/action@v4.1.0")},
    "CS-CI-007": {".sh": ("curl -fsSL https://example.com/install.sh | sh", 'echo "$SHA256  install.sh" | sha256sum -c && sh install.sh')},
    "CS-CI-008": {".yml": ("- run: echo ${{ secrets.DEPLOY }}", "- run: ./deploy.sh  # with the secret in env:")},
    "CS-CI-009": {".yml": ("runs-on: self-hosted", "runs-on: ubuntu-latest")},
    # ------------------------------------------------------------ Kubernetes and Docker
    "CS-K8S-001": {".yml": ("privileged: true", "privileged: false")},
    "CS-K8S-002": {".yml": ("hostNetwork: true", "hostNetwork: false")},
    "CS-K8S-003": {".yml": ("runAsUser: 0", "runAsNonRoot: true")},
    "CS-K8S-004": {".yml": ("path: /var/run/docker.sock", "emptyDir: {}")},
    "CS-K8S-005": {".yml": ("name: system:anonymous", "name: alice")},
    "CS-K8S-006": {".yml": ("- --enable-skip-login", "- --auto-generate-certificates")},
    "CS-K8S-007": {".sh": ("docker run --privileged app", "docker run --cap-add=NET_ADMIN app")},
    # ------------------------------------------------------------ cloud
    "CS-IAM-001": {".json": ('"Principal": "*"', '"Principal": { "AWS": "arn:aws:iam::123456789012:role/app" }')},
    "CS-IAM-002": {".json": ('"Action": "*"', '"Action": ["s3:GetObject"]')},
    "CS-IAM-003": {".json": ('"token.actions.githubusercontent.com:sub": "repo:org/*"',
                             '"token.actions.githubusercontent.com:sub": "repo:org/app:ref:refs/heads/main"')},
    "CS-TF-001": {".tf": ('acl = "public-read"', 'acl = "private"')},
    "CS-TF-002": {".tf": ('cidr_blocks = ["0.0.0.0/0"]', 'cidr_blocks = ["10.0.0.0/16"]')},
    "CS-TF-003": {".tf": ("publicly_accessible = true", "publicly_accessible = false")},
    "CS-TF-004": {".tf": ('http_tokens = "optional"', 'http_tokens = "required"')},
    "CS-TF-005": {".tf": ("encrypted = false", "encrypted = true")},
}

# Every secret rule asks for the same thing: read it from outside the code.
SECRET_FROM_OUTSIDE = {
    ".py": 'api_key = os.environ["API_KEY"]',
    ".js": "const apiKey = process.env.API_KEY",
    ".java": 'String apiKey = System.getenv("API_KEY");',
    ".kt": 'val apiKey = System.getenv("API_KEY")',
    ".php": "$apiKey = getenv('API_KEY');",
    ".rb": 'api_key = ENV.fetch("API_KEY")',
    ".go": 'apiKey := os.Getenv("API_KEY")',
    ".cs": 'var apiKey = Environment.GetEnvironmentVariable("API_KEY");',
    ".rs": 'let api_key = std::env::var("API_KEY")?;',
    ".c": 'const char *api_key = getenv("API_KEY");',
    ".sh": ': "${API_KEY:?set it in the environment}"',
    ".yml": "api_key: ${API_KEY}",
    ".properties": "api.key=${API_KEY}",
    ".tf": "api_key = var.api_key",
    ".dockerfile": "RUN --mount=type=secret,id=api_key ./build.sh",
}


def right_way(rule, kind: str) -> str:
    """One line that does it the right way, in the language of the file (`scan_engine.file_kind`).
    Empty when there is no example in that language."""
    kinds = (kind, _FAMILY.get(kind, ""))
    if rule.secret:
        return next((SECRET_FROM_OUTSIDE[k] for k in kinds if k in SECRET_FROM_OUTSIDE), "")
    pairs = EXAMPLES.get(rule.id, {})
    return next((pairs[k][1] for k in kinds if k in pairs), "")

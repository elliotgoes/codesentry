"""Collect every candidate line from archives/folders into JSONL (reads in memory, extracts nothing).
usage: collect.py <out.jsonl> <path>...      path = archive or folder of files"""
import io, json, os, re, sys, tarfile, zipfile
from multiprocessing import Pool
EXTS = {".py",".js",".ts",".jsx",".tsx",".java",".kt",".c",".cpp",".cc",".h",".hpp",".cs",".php",".rb",".go",".rs",".sh",".lua",".gd",".vue",".svelte",".ejs",".erb",".twig",".cshtml",".jsp",".aspx",
 ".json",".yml",".yaml",".ini",".cfg",".conf",".properties",".toml",".xml",".env",".config",".tf",".html",".md",".txt"}
SKIP = {".git"}
# loose: any key holding a keyword, closed by quote/bracket/comma, then an operator and a quoted value
WORD = r"(?:password|passwd|pwd|senha|secret|api[_-]?key|token|auth|pass)"
CAND = re.compile(r"(?i)(?P<pre>(?:\[\s*(?::|[uUrRbB]?['\"])?\s*)?)(?P<key>[\w.-]{0,60}?" + WORD + r"[\w.-]{0,60})(?P<close>['\"]?\s*\]?)\s*(?P<op>\|\|=|\?\?=|=>|[:=,])\s*(?P<q>['\"`])(?P<val>[^'\"`\n]{6,1000})(?P=q)")
QUICK = re.compile(r"(?i)pass|pwd|senha|secret|api[_-]?key|token|auth")
def lines(name, data, pkg, out):
    ext = os.path.splitext(name)[1].lower()
    if os.path.basename(name).startswith(".env"): ext = ".env"
    if ext not in EXTS or len(data) > 1_000_000: return 0
    text = data.decode("utf-8", "ignore")
    if not QUICK.search(text): return 1
    for n, line in enumerate(io.StringIO(text, newline=None), 1):
        if not QUICK.search(line): continue
        for m in CAND.finditer(line):
            a, b = max(0, m.start() - 160), min(len(line), m.end() + 60)
            out.append({"pkg": pkg, "file": name, "line": n, "ext": ext, "pre": m["pre"], "key": m["key"], "close": m["close"], "op": m["op"],
                        "val": m["val"], "ctx": line[a:b].rstrip("\n"), "at": m.start() - a, "bol": a == 0})
    return 1
def one(path):
    out, n, pkg = [], 0, os.path.basename(path.rstrip("/"))
    try:
        if os.path.isdir(path):
            for root, dirs, files in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SKIP]
                for f in files:
                    p = os.path.join(root, f)
                    if os.path.isfile(p) and not os.path.islink(p):
                        n += lines(os.path.relpath(p, path), open(p, "rb").read(1_000_001), pkg, out)
        elif zipfile.is_zipfile(path):
            z = zipfile.ZipFile(path)
            for i in z.infolist():
                if not i.is_dir() and i.file_size <= 1_000_000: n += lines(i.filename, z.read(i), pkg, out)
        else:
            t = tarfile.open(path)
            for m in t:
                if m.isfile() and m.name == "data.tar.gz":
                    t2 = tarfile.open(fileobj=io.BytesIO(t.extractfile(m).read()))
                    for m2 in t2:
                        if m2.isfile() and m2.size <= 1_000_000: n += lines(m2.name, t2.extractfile(m2).read(), pkg, out)
                elif m.isfile() and m.size <= 1_000_000:
                    n += lines(m.name, t.extractfile(m).read(), pkg, out)
    except Exception as e:
        return pkg, n, out, f"{type(e).__name__}: {e}"
    return pkg, n, out, ""
if __name__ == "__main__":
    paths = sorted(sys.argv[2:], key=lambda p: -(os.path.getsize(p) if os.path.isfile(p) else 10**9))
    files = cands = 0
    with open(sys.argv[1], "w") as fh, Pool(4) as pool:
        for pkg, n, out, err in pool.imap_unordered(one, paths, chunksize=1):
            files += n; cands += len(out)
            if err: print("ERR", pkg, err)
            for r in out: fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print("files", files, "candidates", cands)

"""Download packages (archives only, nothing is extracted or run).
usage: fetch.py <dest> <list>   list lines: npm:name pypi:name gem:name url:https://... """
import json, os, re, sys, urllib.request, urllib.parse
from concurrent.futures import ThreadPoolExecutor
MAX = 90_000_000
def get(url, tries=3):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "corpus-fetch/1.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                n = int(r.headers.get("Content-Length") or 0)
                if n > MAX: raise ValueError(f"too big {n}")
                return r.read()
        except ValueError: raise
        except Exception as e:
            if i == tries - 1 or getattr(e, "code", 0) == 404: raise
def resolve(spec):
    kind, name = spec.split(":", 1)
    if kind == "npm":
        d = json.loads(get("https://registry.npmjs.org/%s/latest" % name.replace("/", "%2F")))
        return d["dist"]["tarball"], f"npm__{name.replace('/', '+')}-{d['version']}.tgz"
    if kind == "pypi":
        d = json.loads(get(f"https://pypi.org/pypi/{name}/json"))
        u = sorted(d["urls"], key=lambda x: (x["packagetype"] != "sdist", x["size"]))
        return u[0]["url"], "pypi__" + u[0]["filename"]
    if kind == "gem":
        d = json.loads(get(f"https://rubygems.org/api/v1/gems/{name}.json"))
        return f"https://rubygems.org/downloads/{name}-{d['version']}.gem", f"gem__{name}-{d['version']}.gem"
    return name, "src__" + urllib.parse.unquote(name.rsplit("/", 1)[1])
def one(spec):
    try:
        url, fn = resolve(spec)
        p = os.path.join(DEST, fn)
        if not os.path.exists(p):
            b = get(url)
            with open(p + ".part", "wb") as f: f.write(b)
            os.rename(p + ".part", p)
        return f"ok   {spec} {os.path.getsize(p)//1024}K"
    except Exception as e:
        return f"FAIL {spec} {type(e).__name__} {str(e)[:80]}"
DEST, LIST = sys.argv[1], sys.argv[2]
specs = [s for s in open(LIST).read().split() if not s.startswith("#")]
with ThreadPoolExecutor(6) as ex:
    res = list(ex.map(one, specs))
print("\n".join(r for r in res if r.startswith("FAIL")))
print(sum(r.startswith("ok") for r in res), "of", len(specs))

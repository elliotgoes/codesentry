"""Bracket candidates through the two existing value filters.
usage: brackets.py "=" strict|looseonly <candidates.jsonl>..."""
import json, os, sys, re, collections
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from codesentry import rules_db as R, rules_secrets_extra as X
OP = sys.argv[1].split("|"); mode = sys.argv[2]; files = sys.argv[3:]
IDX = re.compile(R.SECRET_KEY + r"(?P<index>['\"]?\s*\])\s*(?P<op>=)\s*(?P<q>['\"])(?P<secret>[^'\"\n]{6,1000})(?P=q)")
seen, rep = collections.Counter(), {}
tot = loose = strict = 0
for p in files:
    for l in open(p):
        r = json.loads(l)
        if "]" not in r["close"] or r["op"] not in OP: continue
        for m in IDX.finditer(r["ctx"]):
            tot += 1
            s = X._secret_in_array(m)
            v = m["secret"].strip()
            lo = bool(v) and not R.is_placeholder(v) and not R._VERSION.fullmatch(v) and not R._INTERPOLATED.fullmatch(v) and (not any(c.isspace() for c in v) or bool(R._AUTH_SCHEME.fullmatch(v)) or (bool(R._PASSWORD_KEY.search(m["key"])) and bool(R._STRONG_CHAR.search(v)) and len(v.split()) <= 6 and v[-1] not in ".?!:;,"))
            loose += lo; strict += s
            if (mode == "strict" and s) or (mode == "looseonly" and lo and not s):
                k = (r["pkg"][:28], m["key"], v[:70]); seen[k] += 1; rep[k] = (r["file"][-50:], r["line"])
print("total", tot, "loose", loose, "strict", strict)
for k, n in seen.most_common(400): print(n, *k, "|", *rep[k])

# test_tokens.py
# Tokens of known services (CS-SEC-026 to 091) are found by their own text, whatever the variable is called.
# They are assembled here at runtime from invented filler: no token-shaped string sits in this file.
import time

import pytest

from codesentry.rules_db import RULES
from codesentry.scan_engine import scan_file

MIXED = "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8s9T0u1V2w3X4y5Z6" * 8
LOWER, UPPER = MIXED.lower(), MIXED.upper()
HEX = "0f1e2d3c4b5a69788796a5b4c3d2e1f0" * 8
DIGITS = "1029384756" * 4


def _tok(*parts, filler=None):
    """Joins texts and fillers: (HEX, 32) is 32 characters of HEX, or of `filler`."""
    return "".join(p if isinstance(p, str) else filler * p[1] if filler else p[0][:p[1]] for p in parts)


# (rule, parts of the token)
TOKENS = [
    ("026", "pypi-", "AgEI", (MIXED, 60)),
    ("027", "rubygems", "_", (HEX, 48)),
    ("028", "dckr_pat", "_", (MIXED, 27)),
    ("028", "dckr_oat", "_", (MIXED, 32)),
    ("029", "cio", (MIXED, 32)),
    ("030", "CLOJARS", "_", (LOWER, 60)),
    ("031", "oy2", (LOWER, 43)),
    ("032", "AKCp", (MIXED, 69)),
    ("032", "cmVmd", (MIXED, 59)),
    ("033", "glsa", "_", (MIXED, 32), "_", (HEX, 8)),
    ("033", "glc", "_", (MIXED, 80), "=="),
    ("033", "eyJrIjoi", (MIXED, 42)),
    ("034", "NRAK", "-", (UPPER, 27)),
    ("034", "NRII", "-", (MIXED, 32)),
    ("035", "sntrys", "_eyJ", (MIXED, 60), "_", (MIXED, 43)),
    ("035", "sntryu", "_", (HEX, 64)),
    ("036", "dt0c01", ".", (UPPER, 24), ".", (UPPER, 64)),
    ("037", "hvs", ".", (MIXED, 95)),
    ("037", "hvb", ".", (MIXED, 140)),
    ("038", (MIXED, 14), ".atlasv1", ".", (MIXED, 67)),
    ("039", "dapi", (HEX, 32)),
    ("039", "dapi", (HEX, 32), "-2"),
    ("040", "pul", "-", (HEX, 40)),
    ("041", "pscale", "_tkn_", (MIXED, 43)),
    ("041", "pscale", "_pw_", (MIXED, 43)),
    ("042", "sbp", "_", (HEX, 40)),
    ("042", "sb_secret", "_", (MIXED, 31)),
    ("043", "fo1", "_", (MIXED, 43)),
    ("043", "fm2", "_", (MIXED, 120), "="),
    ("044", "nfp", "_", (MIXED, 36)),
    ("045", "HRKU", "-AA", (MIXED, 58)),
    ("046", "dp.pt", ".", (MIXED, 43)),
    ("046", "dp.st", ".production.", (MIXED, 43)),
    ("047", "LTAI", (MIXED, 20)),
    ("048", "aB3", "8Q~", (MIXED, 33)),
    ("049", "ya29", ".", (MIXED, 120)),
    ("049", "1//0", (MIXED, 60)),
    ("050", "v1.0", "-", (HEX, 24), "-", (HEX, 146)),
    ("051", "sha256", "~", (MIXED, 43)),
    ("052", "tskey", "-auth-", (MIXED, 17), "-", (MIXED, 32)),
    ("053", "tk-us", "-", (MIXED, 48)),
    ("054", "4b1d", (MIXED, 38)),
    ("055", "pat", ".", (MIXED, 22), ".", (MIXED, 24), ".", (MIXED, 20)),
    ("056", "API", "-", (UPPER, 26)),
    ("057", "CCIPAT", "_", (MIXED, 22), "_", (HEX, 40)),
    ("058", "pnu", "_", (MIXED, 36)),
    ("059", "sqp", "_", (HEX, 40)),
    ("060", "ico", "-", (MIXED, 32)),
    ("061", "EAAA", (MIXED, 60)),
    ("061", "sq0atp", "-", (MIXED, 22)),
    ("062", "whsec", "_", (MIXED, 32)),
    ("063", "access_token", "$production$", (LOWER, 16), "$", (HEX, 32)),
    ("064", "APP_USR", "-", (DIGITS, 16), "-", (DIGITS, 6), "-", (HEX, 32), "-", (DIGITS, 9)),
    ("065", "FLWSECK", "-", (HEX, 32), "-X"),
    ("065", "FLWSECK", "_TEST-", (HEX, 32), "-X"),
    ("066", "EZAK", (MIXED, 54)),
    ("067", "shippo", "_live_", (HEX, 40)),
    ("067", "shippo", "_test_", (HEX, 40)),
    ("068", "duffel", "_live_", (MIXED, 43)),
    ("069", "pat", (MIXED, 14), ".", (HEX, 64)),
    ("070", "ATATT3", (MIXED, 180), "=", (HEX, 8)),
    ("070", "ATBB", (MIXED, 32)),
    ("071", "ntn", "_", (DIGITS, 11), (MIXED, 35)),
    ("072", "lin", "_api_", (MIXED, 40)),
    ("073", "PMAK", "-", (HEX, 24), "-", (HEX, 34)),
    ("074", "figd", "_", (MIXED, 40)),
    ("075", "CFPAT", "-", (MIXED, 43)),
    ("076", "key", "-", (HEX, 32)),
    ("077", (HEX, 32), "-us", "12"),
    ("078", "xkeysib", "-", (HEX, 64), "-", (MIXED, 16)),
    ("079", "EAAC", (MIXED, 150)),
    ("080", "sk", ".eyJ", (MIXED, 60), ".", (MIXED, 22)),
    ("081", "p8e", "-", (MIXED, 32)),
    ("082", "rdme", "_", (LOWER, 70)),
    ("083", "fio-u", "-", (MIXED, 64)),
    ("084", "s-s4t2ud", "-", (HEX, 64)),
    ("085", "sm_aat", "_", (MIXED, 16)),
    ("086", "ops", "_eyJ", (MIXED, 260)),
    ("086", "A3", "-", (UPPER, 6), "-", (UPPER, 11), "-", (UPPER, 5), "-", (UPPER, 5), "-", (UPPER, 5)),
    ("087", "AGE-SECRET-KEY", "-1", (UPPER, 58)),
    ("088", "gldt", "-", (MIXED, 20)),
    ("088", "glrt", "-t1_", (MIXED, 27), ".", (LOWER, 9)),
    ("088", "GR1348941", (MIXED, 20)),
    ("089", "xapp", "-1-", (UPPER, 11), "-", (DIGITS, 13), "-", (HEX, 64)),
    ("090", "pplx", "-", (MIXED, 48)),
    ("090", "gsk", "_", (MIXED, 52)),
    ("090", "r8", "_", (MIXED, 37)),
    ("090", "xai", "-", (MIXED, 80)),
    ("090", "sk-or-v1", "-", (HEX, 64)),
    ("090", "nvapi", "-", (MIXED, 64)),
    ("090", "lsv2", "_pt_", (HEX, 32), "_", (HEX, 10)),
    ("090", "ABSK", (MIXED, 120), "="),
    ("090", "sk", "-", (MIXED, 20), "T3Blbk", "FJ", (MIXED, 20)),
    ("091", "SWMTKN", "-1-", (LOWER, 50), "-", (LOWER, 25)),
]
_IDS = [f"{t[0]}-{t[1]}" for t in TOKENS]


@pytest.mark.parametrize("token", TOKENS, ids=_IDS)
def test_token_is_found_by_its_format_and_masked(tmp_path, token):
    secret = _tok(*token[1:])
    f = tmp_path / "notes.txt"                                  # no name next to it says what it is
    for line in (f"value: {secret}", f'x("{secret}")', f"see {secret}, please", f"?k={secret}&x=1"):
        f.write_text(line + "\n")
        assert ["CS-SEC-" + token[0]] == [h.rule_id for h in scan_file(str(f))], line[:20]
        assert all(secret[-8:] not in h.snippet for h in scan_file(str(f)))


@pytest.mark.parametrize("token", TOKENS, ids=_IDS)
def test_same_format_without_a_real_value_is_quiet(tmp_path, token):
    """Tokens in documentation: the right text at the start, then xxxx, 0000 or the same letter."""
    f = tmp_path / "notes.txt"
    for filler in "x0A":
        shape = _tok(*token[1:], filler=filler)
        f.write_text(f"value: {shape}\n")
        assert scan_file(str(f)) == [], shape[:30]


def test_every_token_rule_has_an_example():
    rules = {r.id[-3:] for r in RULES if r.id.startswith("CS-SEC-") and r.id >= "CS-SEC-026"}
    assert rules == {t[0] for t in TOKENS}


def test_names_and_longer_strings_are_not_tokens(tmp_path):
    f = tmp_path / "a.js"
    lines = ["import x from 'glft-navigation-sidebar-item-selected'",
             "const ASIAPACIFICSOUTHEAST = 1; region = ASIAPACIFICNORTHEAST",
             "API-DOCUMENTATION-AND-REFERENCES  API-ABCDEFGHIJKLMNOPQRSTUVWXYZ",
             _tok("digest sha256", ":", HEX[:64]), _tok("sha", "256-", MIXED[:43], "="),
             _tok("x", "dapi", HEX[:32]), _tok("dapi", HEX[:33]), _tok("sub", "key", HEX[:32]),
             _tok("figma_figd", "_", MIXED[:40]), _tok("key-", HEX[:31])]
    f.write_text("\n".join(lines) + "\n")
    assert [(h.line, h.rule_id) for h in scan_file(str(f))] == []


@pytest.mark.parametrize("line,rule", [
    (_tok("id = ASIA", "5XQ2ZK7WM3NPLRTB"), "CS-SEC-001"),
    (_tok("x = xoxe", "-1-", MIXED[:146]), "CS-SEC-004"),
    (_tok("x = xoxe", ".xoxp-1-", MIXED[:163]), "CS-SEC-004"),
    (_tok("x = shp", "ss_", HEX[:32]), "CS-SEC-019"),
    (_tok("x = do", "o_v1_", HEX[:64]), "CS-SEC-019"),
    (_tok("x = do", "r_v1_", HEX[:64]), "CS-SEC-019"),
    (_tok("u = https://hooks.slack", ".com/workflows/", "T0AAAAAAA/A0BBBBBBB/", DIGITS[:18], "/", MIXED[:24]), "CS-SEC-013"),
])
def test_other_formats_of_services_already_known(tmp_path, line, rule):
    (tmp_path / "a.txt").write_text(line + "\n")
    [hit] = scan_file(str(tmp_path / "a.txt"))
    assert hit.rule_id == rule and "****" in hit.snippet


def test_long_lines_stay_linear(tmp_path):
    def cost(n):
        text = ("pat." + MIXED[:30] + " eyJrIjoi dp.st.a hvs. EAA key- " + "A" * 40 + "-_.") * n
        start = time.perf_counter()
        for r in RULES:
            if r.id.startswith("CS-SEC-"):
                list(r.pattern.finditer(text))
        return time.perf_counter() - start
    cost(50)
    small, large = min(cost(250) for _ in range(3)), min(cost(1000) for _ in range(3))
    assert large < small * 12                                    # 4 times the text

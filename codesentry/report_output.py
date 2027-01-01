# report_output.py
# Output formatters: text, JSON and SARIF 2.1.0 (GitHub code scanning).

import html
import json
from datetime import datetime, timezone
from typing import List, Sequence
from urllib.parse import quote

from .scan_engine import Finding, Ignored, SkippedFile, file_kind
from .rules_db import RULES, SEVERITY_ORDER
from .rules_examples import EXAMPLES, right_way

_SARIF_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_RULE_BY_ID = {r.id: r for r in RULES}
# The name that Markdown gives to a language, when it is not its extension.
_MARKDOWN = {".py": "python", ".js": "javascript", ".yml": "yaml", ".rb": "ruby", ".cs": "csharp", ".sh": "bash",
             ".tf": "hcl", ".config": "xml", ".env": "ini"}


def ignored_summary(ignored: Sequence[Ignored]) -> str:
    """One line on the findings that comments in the code silence. Empty when there are none."""
    if not ignored:
        return ""
    bare = sum(1 for i in ignored if not i.reason)
    return f"Ignored by comments in the code: {len(ignored)}" + (f" ({bare} without a reason)" if bare else "")


def as_text(findings: List[Finding], notes: Sequence[str] = ()) -> str:
    """`notes`: lines for the end, about what is not in the list."""
    if not findings:
        return "\n".join(["No issues found.", *notes])
    out = []
    for f in findings:
        out.append(f"[{f.severity}] {f.rule_id} {f.file}:{f.line}")
        out.append(f"    {f.name} ({f.cwe}), confidence: {f.confidence}")
        out.append(f"    > {f.snippet}")
        out.append(f"    fix: {f.fix}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    out.append(f"\nTotal: {len(findings)} | HIGH: {counts['HIGH']} | "
               f"MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']}")
    return "\n".join(out + list(notes))


def as_json(findings: List[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2, ensure_ascii=False)


def _uri(file: str) -> str:
    """The file as SARIF wants it: a space, a # or a % in the name would make it another address."""
    if "://" in file:           # a page of --site
        return file
    return quote(file.replace("\\", "/"), safe="/:@!$&'()*+,;=~", errors="surrogateescape")


def _sarif_help(rule) -> dict:
    """What GitHub shows next to an alert: the advice, and the line to write instead of the reported one."""
    parts = [rule.fix]
    for kind, (bad, good) in EXAMPLES.get(rule.id, {}).items():
        fence = "```" + _MARKDOWN.get(kind, kind[1:])
        parts += [f"Instead of\n\n{fence}\n{bad}\n```", f"write\n\n{fence}\n{good}\n```"]
    return {"text": rule.fix, **({"markdown": "\n\n".join(parts)} if len(parts) > 1 else {})}


def _sarif_message(f: Finding) -> str:
    _, at, commit = f.file.partition(" (commit ")       # only in what --history finds
    return f"{f.name}{at}{commit}. {f.fix}"


def as_sarif(findings: List[Finding], version: str, skipped: Sequence[SkippedFile] = ()) -> str:
    rules = [{
        "id": r.id,
        "name": r.name,
        "shortDescription": {"text": r.name},
        "help": _sarif_help(r),
        "properties": {"tags": [r.cwe], "precision": r.confidence.lower()},
    } for r in RULES]
    results = [{
        "ruleId": f.rule_id,
        "level": _SARIF_LEVEL[f.severity],
        "message": {"text": _sarif_message(f)},
        "properties": {"confidence": f.confidence},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": _uri(f.file)},
            "region": {"startLine": f.line, "startColumn": f.column},
        }}],
    } for f in findings]
    run = {
        "tool": {"driver": {"name": "CodeSentry", "version": version, "rules": rules}},
        "results": results,
    }
    if skipped:
        # Files that were not scanned are not "clean": say so in the run.
        run["invocations"] = [{
            "executionSuccessful": True,
            "toolExecutionNotifications": [{
                "level": "warning",
                "message": {"text": f"File not scanned: {s.reason}."},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": _uri(s.file)}}}],
            } for s in skipped],
        }]
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [run],
    }
    return json.dumps(doc, indent=2)


_HTML_CSS = """
:root{color-scheme:dark}
*{box-sizing:border-box}
body{margin:0;background:#0c0c0c;color:#d6d6d6;font:14px/1.5 ui-monospace,SFMono-Regular,Consolas,Menlo,monospace}
main{max-width:880px;margin:0 auto;padding:40px 20px 60px}
h1{margin:0;font-size:28px;letter-spacing:.35em;color:#ff5f5f;font-weight:700}
.sub{color:#6c6c6c;margin:4px 0 28px}
.bar{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:24px;border-top:1px solid #262626;border-bottom:1px solid #262626;padding:14px 0}
.bar button{background:none;color:#d6d6d6;border:1px solid #2a2a2a;padding:5px 12px;font:inherit;cursor:pointer}
.bar button:hover{border-color:#555}
.bar button.on{border-color:#ff5f5f;color:#ff5f5f}
.f{border-left:3px solid #444;padding:6px 0 6px 14px;margin:0 0 20px}
.f.HIGH{border-color:#ff5f5f}.f.MEDIUM{border-color:#ffd75f}.f.LOW{border-color:#5fd7d7}
.top{color:#8a8a8a;word-break:break-all}
.sev{font-weight:700}.HIGH .sev{color:#ff5f5f}.MEDIUM .sev{color:#ffd75f}.LOW .sev{color:#5fd7d7}
.name{margin:2px 0}
pre{margin:6px 0;padding:8px 10px;background:#141414;color:#9e9e9e;overflow-x:auto;white-space:pre-wrap;word-break:break-all}
.fix{color:#8a8a8a}
.fix code{color:#5fd75f;font:inherit;word-break:break-word}
.ok{color:#5fd75f}
.note{color:#8a8a8a;margin-top:30px;word-break:break-word}
.note summary{cursor:pointer}
.hide{display:none}
"""

_HTML_JS = """
var btns=document.querySelectorAll('.bar button'),cards=document.querySelectorAll('.f');
btns.forEach(function(b){b.addEventListener('click',function(){
btns.forEach(function(x){x.classList.remove('on')});b.classList.add('on');
var s=b.getAttribute('data-sev');
cards.forEach(function(c){c.classList.toggle('hide',s!=='ALL'&&c.getAttribute('data-sev')!==s)});
});});
"""

def _example(f: Finding) -> str:
    """One line that does it the right way, in the language of the file."""
    rule = _RULE_BY_ID.get(f.rule_id)
    line = right_way(rule, file_kind(f.file.partition(" (commit ")[0])) if rule else ""
    return f'<div class="fix">for example: <code>{html.escape(line)}</code></div>' if line else ""


_CSP = "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"


def as_html(findings: List[Finding], version: str, skipped: Sequence[SkippedFile] = (),
            generated: str = "", notes: Sequence[str] = (), ignored: Sequence[Ignored] = ()) -> str:
    """One self-contained page (no external files, no network). Everything that comes from the
    scanned code is escaped."""
    esc = html.escape
    generated = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER}
    buttons = [f'<button class="on" data-sev="ALL">All {len(findings)}</button>'] + [
        f'<button data-sev="{s}">{s.title()} {counts[s]}</button>' for s in ("HIGH", "MEDIUM", "LOW")]
    cards = []
    for f in findings:
        cards.append(
            f'<article class="f {esc(f.severity)}" data-sev="{esc(f.severity)}">'
            f'<div class="top"><span class="sev">[{esc(f.severity)}]</span> {esc(f.rule_id)} &nbsp; '
            f'{esc(f.file)}:{f.line}</div>'
            f'<div class="name">{esc(f.name)} <span class="top">({esc(f.cwe)}), '
            f'confidence: {esc(f.confidence)}</span></div>'
            f'<pre>{esc(f.snippet)}</pre>'
            f'<div class="fix">fix: {esc(f.fix)}</div>{_example(f)}</article>')
    body = "\n".join(cards) if cards else '<p class="ok">No issues found.</p>'
    foot = [f"<div>{esc(note)}</div>" for note in notes]
    foot += [f"<div>skipped {esc(s.file)}: {esc(s.reason)}</div>" for s in skipped]
    if ignored:
        rows = "".join(f"<div>{esc(i.finding.rule_id)} {esc(i.finding.file)}:{i.finding.line}"
                       + (f" until {esc(i.until)}" if i.until else "") + f": {esc(i.reason or 'no reason given')}</div>"
                       for i in ignored)
        foot.append(f"<details><summary>What the comments ignore</summary>{rows}</details>")
    note_block = f'<div class="note">{"".join(foot)}</div>' if foot else ""
    return (
        '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        f'<meta http-equiv="Content-Security-Policy" content="{_CSP}">'
        f'<title>CodeSentry report</title><style>{_HTML_CSS}</style></head><body><main>'
        f'<h1>CODESENTRY</h1><div class="sub">static code scanner v{esc(version)} &middot; {esc(generated)}</div>'
        f'<div class="bar">{"".join(buttons)}</div>\n{body}\n{note_block}'
        f'<script>{_HTML_JS}</script></main></body></html>\n')

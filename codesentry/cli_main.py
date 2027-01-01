# cli_main.py
# Command-line entry point.

import os
import sys
import argparse

from . import __version__
from .scan_engine import scan, by_importance, use_salt, MAX_FILE_BYTES
from .baseline import read_baseline, write_baseline, compare, BaselineError
from .report_output import as_text, as_json, as_sarif, as_html, ignored_summary
from .rules_db import SEVERITY_ORDER
from .deps_check import check_deps, find_manifests, not_checked_warning, DepsError
from .history_scan import scan_history, is_git_repo, HistoryError
from .changed_scan import scan_changed, ChangesError
from .repo_fetch import is_repo_url, scan_repo, RepoError
from .site_scan import scan_site, SiteError


def _file_size(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be 0 (no limit) or more")
    return value


def _jobs(text: str) -> int:
    value = int(text)
    if not 1 <= value <= 61:        # the most that Windows takes
        raise argparse.ArgumentTypeError("must be from 1 to 61")
    return value


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="codesentry",
        description="Find hardcoded secrets and common vulnerabilities in source code.")
    p.add_argument("paths", nargs="*", help="files, folders or GitHub repo links to scan (no paths: open the menu)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif", "html"], default="text",
                   help="output format (default: text)")
    p.add_argument("-s", "--min-severity", choices=list(SEVERITY_ORDER), default="LOW",
                   type=str.upper, help="only report findings at or above this level")
    p.add_argument("--min-confidence", choices=list(SEVERITY_ORDER), default="LOW", type=str.upper,
                   help="only report findings it is at least this sure of; tests, examples and "
                        "documentation are one level lower (default: LOW, everything)")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="HIGH", type=str.upper,
                   help="exit with code 1 if a finding at or above this level exists (default: HIGH)")
    p.add_argument("-e", "--exclude", action="append", default=[], metavar="GLOB",
                   help="glob to skip (repeatable), relative to the scanned folder or a "
                        "file/folder name; '**' crosses folders, e.g. --exclude 'tests/*'")
    changed = p.add_mutually_exclusive_group()
    changed.add_argument("--staged", action="store_true",
                         help="only report what the staged changes add, for a pre-commit hook")
    changed.add_argument("--diff", metavar="REF",
                         help="only report what was added since this branch, tag or commit, e.g. origin/main")
    known = p.add_mutually_exclusive_group()
    known.add_argument("--baseline", metavar="FILE",
                       help="leave out the findings accepted in this file and report only the new ones")
    known.add_argument("--write-baseline", metavar="FILE",
                       help="accept every finding of this run and write them to this file (secrets stay masked)")
    p.add_argument("--max-file-size", type=_file_size, default=MAX_FILE_BYTES, metavar="BYTES",
                   help=f"skip files larger than this and list them on stderr "
                        f"(default: {MAX_FILE_BYTES}; 0 = no limit)")
    p.add_argument("-j", "--jobs", type=_jobs, metavar="N",
                   help="processes that share a big scan (default: one per CPU, at most 8)")
    p.add_argument("--keep", action="store_true",
                   help="keep the downloaded copy of GitHub repos (see the menu to delete it)")
    p.add_argument("--deps", action="store_true",
                   help="also check pinned dependencies (requirements.txt, package.json) "
                        "for known vulnerabilities via OSV.dev (sends package names and versions)")
    p.add_argument("--history", action="store_true",
                   help="also look for secrets in the git history of local repositories (committed once, later removed)")
    p.add_argument("--site", action="append", default=[], metavar="URL",
                   help="passive check of a live website (TLS, headers, cookies, CORS, exposed files, leaks in its "
                        "JavaScript); repeatable. With --deps its JavaScript libraries are checked on OSV.dev")
    p.add_argument("--i-have-permission", action="store_true",
                   help="confirm you own the site(s) given to --site or may test them")
    p.add_argument("-o", "--output", metavar="FILE", help="write the report to a file")
    p.add_argument("-v", "--version", action="version", version=f"codesentry {__version__}")
    return p


def _utf8_output() -> None:
    """Write UTF-8. On Windows a pipe or a redirect (`codesentry . -f json > report.json`) uses the
    console code page, and the first emoji in the scanned code raised UnicodeEncodeError: the report
    came out empty and the exit code was 1, the same as "findings found". The menu already did this.
    On Linux the name of a file can have bytes that are not UTF-8: they come out as \\udce9."""
    for stream in (sys.stdout, sys.stderr):
        encoding = (getattr(stream, "encoding", None) or "").lower().replace("-", "").replace("_", "")
        try:
            stream.reconfigure(encoding=None if encoding in ("utf8", "utf8sig") else "utf-8",
                               errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass


def _output_error(path: str, reason) -> int:
    print(f"codesentry: could not write {path}: {reason}", file=sys.stderr)
    return 2


def main(argv=None) -> int:
    _utf8_output()
    parser = build_parser()
    args = parser.parse_args(argv)

    only_changed = args.staged or args.diff is not None
    if only_changed and not args.paths:
        args.paths = ["."]
    if not args.paths and not args.site:
        if sys.stdin.isatty():
            from .menu_ui import start
            return start()
        parser.error("the following arguments are required: paths")

    if args.site and not args.i_have_permission:
        print("codesentry: --site only checks sites you own or may test; confirm with --i-have-permission",
              file=sys.stderr)
        return 2

    links = [p for p in args.paths if not os.path.exists(p) and is_repo_url(p)]
    local = [p for p in args.paths if p not in links]
    missing = [p for p in local if not os.path.exists(p)]
    if missing:
        print(f"Path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    if only_changed and (links or args.site or args.history or args.deps or args.write_baseline):
        parser.error("--staged and --diff only work on the files of a git repository on this computer, and "
                     "without --history, --deps and --write-baseline")
    for target in filter(None, (args.output, args.write_baseline)):  # checked before the scan, which can take a while
        if os.path.isdir(target):
            return _output_error(target, "it is a folder")
        if not os.path.isdir(os.path.dirname(target) or "."):
            return _output_error(target, "folder not found")
    baseline = args.baseline or args.write_baseline
    # A baseline that is written again keeps its salt, so only what changed shows up in its diff.
    if args.baseline or (args.write_baseline and os.path.exists(args.write_baseline)):
        try:
            use_salt(read_baseline(baseline)[0])
        except BaselineError as exc:
            print(f"codesentry: {exc}", file=sys.stderr)
            return 2

    skipped, ignored = [], []
    findings, warnings, notes = [], [], []
    if only_changed:
        scanned: list = []
        for p in local:
            try:
                findings += scan_changed(p, args.diff, args.exclude, args.min_severity, args.max_file_size,
                                         skipped, ignored, scanned)
            except ChangesError as exc:
                print(f"codesentry: {exc}", file=sys.stderr)
                return 2
        notes.append(f"Changed files scanned: {len(scanned)}")
    elif local:
        findings = scan(local, args.exclude, args.min_severity, args.max_file_size, skipped, ignored=ignored,
                        jobs=args.jobs)
    if args.deps and local:
        unchecked: list = []
        try:
            findings += check_deps(find_manifests(local, args.exclude), args.min_severity, unchecked)
        except DepsError as exc:
            warnings.append(f"dependency check failed: {exc}")
        if unchecked:
            warnings.append(not_checked_warning(unchecked))
    if args.history:
        for p in local:
            if not is_git_repo(p):
                warnings.append(f"{p} is not the root of a git repository, history skipped")
                continue
            try:
                # What a comment in the file ignores is known too: nobody can add the comment to an old commit.
                findings += scan_history(p, findings + [i.finding for i in ignored], args.min_severity, args.exclude)
            except HistoryError as exc:
                warnings.append(f"{p}: {exc}")
    for link in links:
        try:
            findings += scan_repo(link, args.min_severity, args.exclude, args.max_file_size, skipped,
                                  args.keep, args.deps, warnings, ignored, args.jobs)
        except RepoError as exc:
            print(f"codesentry: {link}: {exc}", file=sys.stderr)
            return 2
    for site in args.site:
        try:
            findings += scan_site(site, args.min_severity, warnings, args.deps)
        except SiteError as exc:
            print(f"codesentry: {exc}", file=sys.stderr)
            return 2
    sure = SEVERITY_ORDER[args.min_confidence]
    findings = sorted((f for f in findings if SEVERITY_ORDER[f.confidence] >= sure), key=by_importance)
    ignored = [i for i in ignored if SEVERITY_ORDER[i.finding.confidence] >= sure]
    if ignored:
        notes.append(ignored_summary(ignored))
    if baseline:
        try:
            if args.write_baseline:
                write_baseline(baseline, findings)
            findings, accepted, gone = compare(baseline, findings)
        except BaselineError as exc:
            print(f"codesentry: {exc}", file=sys.stderr)
            return 2
        notes.append(f"Accepted in {baseline}: {accepted}")
        if gone and not only_changed:
            warnings.append(f"{gone} of the findings accepted in {baseline} did not come up now. If they were "
                            "fixed, write it again: until then they stay accepted if they come back")
    for w in warnings:
        print(f"codesentry: {w}", file=sys.stderr)
    for s in skipped:
        print(f"codesentry: skipped {s.file}: {s.reason}", file=sys.stderr)
    for note in notes if args.format != "text" else ():  # the text report says it
        print(f"codesentry: {note}", file=sys.stderr)

    if args.format == "json":
        report = as_json(findings)
    elif args.format == "html":
        report = as_html(findings, __version__, skipped, notes=notes, ignored=ignored)
    elif args.format == "sarif":
        report = as_sarif(findings, __version__, skipped)
    else:
        report = as_text(findings, notes)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8", errors="backslashreplace") as fh:
                fh.write(report + "\n")
        except OSError as exc:
            return _output_error(args.output, exc.strerror or exc)
    else:
        print(report)

    limit = SEVERITY_ORDER[args.fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] >= limit for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())

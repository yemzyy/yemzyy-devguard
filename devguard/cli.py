"""Command line entry point and sanitized machine-readable reports."""
from __future__ import annotations
from pathlib import Path
from urllib.parse import quote
import argparse
import json
import sys

from . import __version__
from .scanner import RULES, SEVERITY, Scan, scan

def sarif(result: Scan) -> dict:
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Yemzyy DevGuard", "version": __version__, "rules": [
                {"id": rid, "name": title, "shortDescription": {"text": title}, "help": {"text": fix}, "defaultConfiguration": {"level": "error" if severity == "high" else "warning" if severity == "medium" else "note"}}
                for rid, (severity, title, fix) in RULES.items()
            ]}},
            "results": [{"ruleId": f.rule_id, "level": "error" if f.severity == "high" else "warning" if f.severity == "medium" else "note", "message": {"text": f.title + ". " + f.remediation}, "locations": [{"physicalLocation": {"artifactLocation": {"uri": quote(f.path, safe="/")}, "region": {"startLine": f.line}}}]} for f in result.findings],
            "invocations": [{"executionSuccessful": not result.errors}]
        }]
    }

def render(result: Scan, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(result.to_dict(), indent=2, ensure_ascii=True)
    if fmt == "sarif":
        return json.dumps(sarif(result), indent=2, ensure_ascii=True)
    lines = [f"Yemzyy DevGuard {__version__} | Release preflight", f"Scanned {result.files_scanned} file(s); skipped {result.skipped}; {len(result.findings)} finding(s). Discovery: {result.discovery}."]
    for f in result.findings:
        lines += [f"[{f.severity.upper()}] {f.rule_id}  {f.path!r}:{f.line}  {f.title}", f"  Action: {f.remediation}"]
    if result.errors:
        lines.extend(f"ERROR: {e!r}" for e in result.errors)
    lines.append("Heuristic checks only; a clean report is not a security guarantee.")
    return "\n".join(lines)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="devguard", description="Offline release preflight for your own repository. Does not print matching secret values.")
    parser.add_argument("root", nargs="?", default=".", help="directory to inspect (default: current directory)")
    parser.add_argument("--format", choices=("text", "json", "sarif"), default="text")
    parser.add_argument("--output", type=Path, help="write report to this file instead of stdout")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "none"), default="high", help="exit 1 for findings at or above this severity")
    parser.add_argument("--version", action="version", version=__version__)
    args = parser.parse_args(argv)
    result = scan(Path(args.root))
    rendered = render(result, args.format) + "\n"
    try:
        if args.output:
            # Deliberately avoid following existing paths or overwriting files.
            with args.output.open("x", encoding="utf-8") as fh:
                fh.write(rendered)
        else:
            print(rendered, end="")
    except (OSError, UnicodeError):
        print("Could not write report. Choose a new, writable output path.", file=sys.stderr)
        return 2
    if result.errors:
        return 2
    if args.fail_on != "none" and any(SEVERITY[f.severity] >= SEVERITY[args.fail_on] for f in result.findings):
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())

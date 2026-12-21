"""Read-only, offline source and configuration checks.

A finding is a heuristic, not proof of exploitability. Never retain matching
secret text in a finding, report or exception.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import os
import re
import subprocess

SEVERITY = {"low": 1, "medium": 2, "high": 3}
MAX_BYTES = 1024 * 1024
SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "coverage", ".cache", ".pytest_cache", "vendor"}
TEXT_EXTENSIONS = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".sh", ".ps1", ".bat", ".cmd", ".html", ".tf", ".tfvars", ".xml", ".rb", ".go", ".rs", ".php", ".java", ".cs", ".sql"}
TEXT_NAMES = {"Dockerfile", "Containerfile", ".gitignore", ".dockerignore", "Makefile", "Nginx.conf", "Caddyfile"}
ENV_KEY = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
SECRET_NAME = re.compile(r"(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET)(?:_|$)", re.I)
PUBLIC_PREFIX = re.compile(r"^(?:VITE_|NEXT_PUBLIC_|PUBLIC_|REACT_APP_|NUXT_PUBLIC_)", re.I)
PLACEHOLDERS = re.compile(r"^(?:\$|<|\{\{|example(?:_|$)|sample(?:_|$)|test(?:_|$)|dummy(?:_|$)|placeholder|changeme|change_me|your[_-]|replace[_-]|xxxxx|not[_-]?set)", re.I)
TOKEN_PATTERNS = (
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"),
)
KEY_HEADER = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
ASSIGNMENT = re.compile(r"""(?i)(?<![\w.])["']?([A-Za-z_][A-Za-z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY)|password|secret|token|apiKey)["']?\s*[:=]\s*["']([^"'\r\n]{8,})["']""")
RULES = {
    "DG001": ("high", "Private key block in source", "Remove the key from the repository; rotate it if exposed and store it in a secret manager."),
    "DG002": ("high", "Credential-shaped token", "Verify the token; if real, revoke and rotate it and replace it with a secret reference."),
    "DG003": ("high", "Potential hardcoded application secret", "Move the value into an environment secret or secret manager; rotate it if exposed."),
    "DG004": ("high", "Sensitive variable uses a public client prefix", "Keep sensitive configuration on the server. Public build variables may be sent to browsers."),
    "DG005": ("high", "Non-example environment file tracked by Git", "Remove secret-bearing environment files from version control, add an ignore rule and rotate exposed credentials."),
    "DG006": ("medium", "Debug enabled explicitly", "Ensure debug mode is disabled for production deployments."),
    "DG007": ("high", "Privileged container configured", "Remove privileged mode unless explicitly required; grant only the capabilities used."),
    "DG008": ("high", "Host Docker socket referenced", "Avoid mounting the host Docker socket into application containers; consider a restricted alternative."),
    "DG009": ("medium", "Containerfile lacks explicit USER", "Review whether the final image defaults to root; set an appropriate non-root USER where possible."),
    "DG010": ("medium", "Wildcard CORS origin configured", "Review public API intent and restrict allowed origins for sensitive endpoints."),
    "DG011": ("medium", "GitHub pull_request_target workflow present", "Review handling of untrusted code and inputs, token permissions and any checkout of pull request code."),
    "DG012": ("medium", "Unsafe inline script allowed by CSP", "Review Content-Security-Policy and prefer nonces or hashes when compatible."),
}

@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    path: str
    line: int
    remediation: str

@dataclass
class Scan:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    skipped: int = 0
    errors: list[str] = field(default_factory=list)
    discovery: str = "filesystem"

    def to_dict(self) -> dict:
        return {"schema_version": 1, "discovery": self.discovery, "files_scanned": self.files_scanned, "files_skipped": self.skipped, "errors": self.errors, "findings": [asdict(f) for f in self.findings]}


def _git(root: Path, *args: str) -> bytes | None:
    try:
        p = subprocess.run(["git", "-C", str(root), *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=False, timeout=15)
        return p.stdout if p.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _git_paths(root: Path) -> tuple[set[str], set[str]] | None:
    prefix = _git(root, "rev-parse", "--show-prefix")
    if prefix is None or prefix.strip():
        return None
    tracked = _git(root, "ls-files", "-z")
    all_files = _git(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if tracked is None or all_files is None:
        return None
    decode = lambda raw: {os.fsdecode(s) for s in raw.split(b"\0") if s}
    return decode(all_files), decode(tracked)


def _eligible(rel: str) -> bool:
    p = Path(rel)
    if any(part in SKIP_DIRS for part in p.parts):
        return False
    name = p.name
    return name in TEXT_NAMES or name.startswith(("Dockerfile.", "Containerfile.")) or name == ".env" or name.startswith(".env.") or p.suffix.lower() in TEXT_EXTENSIONS


def _env_example(name: str) -> bool:
    return bool(re.search(r"(?:^|[._-])(?:example|sample|template|dist)(?:$|[._-])", name, re.I))


def _value(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if value[0] in ('"', "'"):
        end = value.find(value[0], 1)
        return value[1:end] if end != -1 else value[1:]
    return value.split(" #", 1)[0].strip()


def _literal(value: str) -> bool:
    return len(value) >= 8 and not PLACEHOLDERS.search(value) and not value.lower() in {"undefined", "null", "development", "production", "false", "true"}


def _finding(rule: str, rel: str, line: int) -> Finding:
    severity, title, remediation = RULES[rule]
    return Finding(rule, severity, title, rel, line, remediation)


def check_text(rel: str, text: str, tracked: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    path = Path(rel)
    name = path.name
    env_file = name == ".env" or name.startswith(".env.")
    example = env_file and _env_example(name)
    if env_file and tracked and not example:
        findings.append(_finding("DG005", rel, 1))
    containerfile = name.startswith(("Dockerfile", "Containerfile"))
    compose = bool(re.match(r"(?:docker-)?compose(?:[.\w-]*)\.ya?ml$", name, re.I))
    workflow = rel.startswith(".github/workflows/") and path.suffix in {".yml", ".yaml"}
    has_user = False
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith(("#", "//", "/*", "*")):
            continue
        if KEY_HEADER.search(line):
            findings.append(_finding("DG001", rel, idx))
        if any(pattern.search(line) for pattern in TOKEN_PATTERNS):
            findings.append(_finding("DG002", rel, idx))
        match = ENV_KEY.match(line) if env_file else None
        if match:
            key, raw = match.groups()
            value = _value(raw)
            if SECRET_NAME.search(key):
                if PUBLIC_PREFIX.search(key) and value and not example:
                    findings.append(_finding("DG004", rel, idx))
                elif _literal(value) and not example:
                    findings.append(_finding("DG003", rel, idx))
        elif not env_file:
            for item in ASSIGNMENT.finditer(line):
                if _literal(item.group(2)):
                    findings.append(_finding("DG003", rel, idx))
                    break
        # Intentionally narrow, explicit configuration patterns.
        if env_file or path.suffix.lower() in {".py", ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg"}:
            if re.match(r"""^\s*["']?(?:DEBUG|FLASK_DEBUG|DJANGO_DEBUG)["']?\s*[:=]\s*["']?(?:true|1|yes)["']?\s*(?:[,#]|$)""", line, re.I):
                findings.append(_finding("DG006", rel, idx))
        if compose and re.match(r"^\s*privileged\s*:\s*(?:true|yes)\s*(?:#.*)?$", line, re.I):
            findings.append(_finding("DG007", rel, idx))
        if compose and "/var/run/docker.sock" in line:
            findings.append(_finding("DG008", rel, idx))
        if containerfile and re.match(r"^\s*FROM\s+", line, re.I):
            has_user = False  # Only consider the final stage.
        if containerfile and re.match(r"^\s*USER\s+\S+", line, re.I):
            has_user = True
        if re.search(r"""(?i)(?:access-control-allow-origin|cors_origin|allow_origins|allowedOrigins)["']?\s*[:=]\s*(?:\[\s*)?["']\*["']""", line):
            findings.append(_finding("DG010", rel, idx))
        if workflow and re.match(r"^\s*pull_request_target\s*:", line):
            findings.append(_finding("DG011", rel, idx))
        if ("content-security-policy" in line.lower() or "script-src" in line.lower()) and "'unsafe-inline'" in line.lower():
            findings.append(_finding("DG012", rel, idx))
    if containerfile and not has_user:
        findings.append(_finding("DG009", rel, 1))
    return findings


def scan(root: Path, max_bytes: int = MAX_BYTES) -> Scan:
    root = root.resolve()
    result = Scan()
    if not root.is_dir():
        result.errors.append("Scan root is not an accessible directory.")
        return result
    git_paths = _git_paths(root)
    tracked: set[str] = set()
    if git_paths is not None:
        files, tracked = git_paths
        result.discovery = "git"
    else:
        files = set()
        def onerror(_: OSError) -> None:
            result.errors.append("A directory could not be enumerated.")
        for current, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
            dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (Path(current) / d).is_symlink()]
            for name in names:
                files.add((Path(current) / name).relative_to(root).as_posix())
    for rel in sorted(files):
        rel = Path(rel).as_posix()
        if not _eligible(rel):
            continue
        file = root / rel
        try:
            # Never read a link, special file, or a path outside the repository.
            if any(p.is_symlink() for p in [file, *file.parents] if p != root and p.is_relative_to(root)):
                result.skipped += 1
                continue
            if not file.is_file() or not file.resolve().is_relative_to(root) or file.stat().st_size > max_bytes:
                result.skipped += 1
                continue
            with file.open("rb") as fh:
                data = fh.read(max_bytes + 1)
            if len(data) > max_bytes or b"\0" in data:
                result.skipped += 1
                continue
            content = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            result.skipped += 1
            continue
        except OSError:
            result.errors.append(f"Could not read: {rel}")
            continue
        result.files_scanned += 1
        result.findings.extend(check_text(rel, content, rel in tracked))
    result.findings = sorted(set(result.findings), key=lambda f: (-SEVERITY[f.severity], f.path, f.line, f.rule_id))
    return result

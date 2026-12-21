# Scope, threat model and limitations

DevGuard reads eligible regular text files in a user-selected directory. At a Git repository root it asks Git for tracked and non-ignored untracked files. If Git is unavailable or the directory is not the root, it walks the directory, pruning a fixed set of build, dependency and virtual environment folders. The fallback does not implement Git ignore semantics. File paths and rule metadata appear in reports; actual matched values do not.

The initial scope is local configuration hygiene. The scanner is not intended to run on hostile filesystems that may be mutated concurrently, to detect malware, to audit third-party code without permission, or to identify every way an application can be attacked.

## Known limitations

- Regular expression heuristics can produce both false positives and false negatives.
- Multiline assignments, encoded credentials, uncommon token formats, generated application bundles, Git history, binary files and files over 1 MiB are not covered.
- Environment files ignored by Git are not scanned at a Git root; tracked files are checked. A local non-example environment file can legitimately hold development-only values, so inspect context.
- Hardcoded-value detection recognizes a subset of assignment/key formats and deliberately treats some obvious placeholders as non-secrets. A real secret resembling a placeholder could be missed.
- The Dockerfile USER check does not resolve base image metadata, numeric identities or whether USER actually runs as a non-root identity.
- Compose checks do not resolve YAML anchors or environment interpolation.
- Debug, CORS, CSP and workflow checks only recognize selected source patterns. They do not evaluate runtime configuration, inspect responses, or prove exploitability.
- No dependency vulnerability database, network scanner, web crawler, attack simulation, secret validity check, Git history audit, or automatic remediation is included.
- SARIF structure is emitted locally; validation against external services is future work.
- Filenames may themselves contain sensitive information. Don't publish reports without reviewing them.

For broader coverage, combine DevGuard with your platform's dependency alerts, established secret scanning, source analysis, dynamic testing and code review.

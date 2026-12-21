# Yemzyy DevGuard

**Offline security release preflight for web application repositories.**

DevGuard is a small, dependency-free Python command-line utility for catching common configuration and credential exposure mistakes before a release. It is designed for solo maintainers, small teams and students who want a readable, repeatable preflight that runs locally and in CI.

It reads files, identifies potential problems and outputs actionable findings without copying matching secret values into reports. There are no required cloud services, API keys or runtime dependencies.

**Status:** 0.1.0 (early alpha). DevGuard is a supplement to established secret scanners, dependency scanners and security reviews, not a replacement for them.

## Quick start

Requires Python 3.10 or newer. Git is optional; when the scan root is a Git repository root, DevGuard uses Git's tracked and non-ignored file list.

From the extracted repository:

```sh
python -m devguard --version
python -m devguard .
python -m devguard /path/to/your/web-project
python -m devguard . --fail-on medium
```

On Windows, use `py -3 -m devguard` if `python` is not available.

Optional installation (may require setuptools and build tools to be available):

```sh
python -m pip install .
devguard /path/to/your/web-project
```

## Try a safe demonstration

Run `python -m examples.demo` from the source directory. This generates an isolated temporary project containing manufactured configuration mistakes, prints a report, and cleans up automatically. No external services or live credentials are used.

## Output and CI

```sh
python -m devguard . --format json --output devguard-report.json
python -m devguard . --format sarif --output devguard-report.sarif
```

Choose a **new output filename** each run; existing reports are never overwritten. Standard output is used if no output path is given.

| Exit code | Meaning |
|---|---|
| 0 | Scan completed and no finding met the configured severity threshold |
| 1 | One or more findings met the threshold |
| 2 | Input, file access or report-writing error |

The default threshold is high. `--fail-on medium` is stricter; `--fail-on none` reports findings without gating a release. Review skipped files and all findings before production deployment.

A GitHub Actions workflow for tests and the scanner itself is included. For a consuming repository, run an installed or locally checked-out DevGuard from its project root using the same command. The SARIF format is intended for downstream integrations; code-scanning ingestion has not yet been tested against GitHub.

## Rule catalog

| Rule | Severity | Check |
|---|---|---|
| DG001 | High | Private-key header in source |
| DG002 | High | Selected credential-shaped tokens |
| DG003 | High | Potential hardcoded application secrets |
| DG004 | High | Sensitive names under public client environment prefixes |
| DG005 | High | Non-example environment file tracked in Git |
| DG006 | Medium | Explicit debug mode |
| DG007 | High | Privileged Compose container |
| DG008 | High | Host Docker socket referenced by Compose |
| DG009 | Medium | No explicit USER instruction in final Dockerfile stage |
| DG010 | Medium | Selected wildcard CORS configuration |
| DG011 | Medium | Block-form pull_request_target workflow event |
| DG012 | Medium | Unsafe inline script policy in selected CSP configuration |

The checks are intentionally narrow. Review context rather than treating every finding as a confirmed vulnerability. See [coverage and limitations](docs/coverage.md).

## Privacy and safety

- Local static analysis only: no network requests, API calls, telemetry, file modification or automatic fixes.
- Scans source/config formats up to 1 MiB each; excludes common vendor/build folders and symbolic links.
- Git-root scans respect untracked ignore rules, but still examine tracked files. Non-Git directory scans use the built-in exclusions instead and do **not** interpret .gitignore.
- Reports contain repository-relative paths, locations, rule names and generic remediation. They do not contain matching secret values or snippets. File paths may still be sensitive, so review reports before sharing.
- Scan only repositories you own or are permitted to inspect.
- If a real credential is exposed, revoke and rotate it immediately. Removing the value from current source does not invalidate it or erase commit history.

## Development

```sh
python -m unittest discover -s tests -v
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for contributing a detector, test or bug report; [SECURITY.md](SECURITY.md) for reporting vulnerabilities in DevGuard.

## Project direction

The initial release prioritizes a reliable local release gate over breadth. Planned work includes rule configuration, additional ecosystem-specific checks, validated code scanning integration and documented comparison against established tools. See [roadmap](docs/roadmap.md).

Licensed under the [MIT License](LICENSE). Independent project; not affiliated with OpenAI, GitHub or the frameworks it recognizes.

## Real-world integration

DevGuard is integrated into the maintainer's existing portfolio website as an automated, report-only security preflight.

- Initial pilot: 14 files scanned, zero findings under the current detection rules.
- Pull request checks: passed.
- Main-branch security workflow: passed.
- Website deployment: passed.

Evidence:
- [Merged integration](https://github.com/yemzyy/adeyemo-portfolio/pull/1)
- [Successful security workflow](https://github.com/yemzyy/adeyemo-portfolio/actions/runs/50924985545)

This pilot demonstrates practical usage by the maintainer. It does not establish independent adoption or guarantee application security.

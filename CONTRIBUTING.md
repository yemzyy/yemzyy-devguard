# Contributing

Bug reports, documentation corrections, rule improvements, and tests are welcome.

1. Create an issue describing expected behavior, observed behavior, and a minimal reproducible example with synthetic values.
2. Fork the project, make a focused branch, and add a regression test.
3. Run `python -m unittest discover -s tests -v`.
4. For changes to rules, document both positive and negative cases, severity, remediation and scope limitations.
5. Open a pull request with a description of the behavior and testing performed.

Do not include live credentials, private source code, personal information or sensitive repository paths in issues, test fixtures, or pull requests. Do not add network requests, external scans or telemetry without a clear design discussion.

Be respectful and constructive. The maintainer may request changes, decline features that broaden scope without evidence, or close duplicate issues.

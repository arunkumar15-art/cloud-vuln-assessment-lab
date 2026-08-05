# Contributing

Thanks for your interest in improving the Cloud-Based Vulnerability
Assessment Lab!

## Getting Started

1. Fork the repository and clone your fork.
2. Follow [`docs/INSTALLATION.md`](docs/INSTALLATION.md) to set up a local
   dev environment.
3. Create a feature branch: `git checkout -b feature/your-feature-name`.

## Development Guidelines

- **Code style**: follow PEP 8. Run `flake8` and `black` before
  committing:
  ```bash
  black backend/ tests/
  flake8 backend/ tests/
  ```
- **Type hints**: add them for new functions/methods where practical.
- **Tests**: add or update tests in `tests/` for any behavior change,
  especially anything touching `validators.py` or `scanner.py` (security-
  critical modules). Run `pytest -v` before opening a PR.
- **Security-sensitive changes**: any change to `scanner.py`,
  `validators.py`, or the authorized-targets logic must preserve:
  - No `shell=True` subprocess calls, ever.
  - No scan target reaching `subprocess.run()` without first passing both
    syntax validation and the authorized-targets whitelist check.
  - Please explain the security reasoning in your PR description.

## Commit Messages

Use clear, imperative-mood messages, e.g. `Add SSL enumeration profile
support`, `Fix pagination off-by-one in scan history`.

## Pull Requests

- Keep PRs focused on a single concern.
- Describe what changed and why.
- Reference any related issue.
- Ensure `pytest -v` passes and the app still boots locally.

## Reporting Security Issues

Please do not open a public issue for security vulnerabilities in this
project itself. Instead, open a private security advisory or contact the
maintainer directly.

## Code of Conduct

Be respectful and constructive. This is an educational/portfolio project
— contributions that improve clarity, security, and correctness are
especially welcome.

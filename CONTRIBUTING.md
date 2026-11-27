# Contributing

Contributions are welcome. Please keep the package zero-dependency, typed,
deterministic, and compatible with Python 3.9 through 3.13.

## Required checks

Run these checks before submitting a change:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py dist
```

## Rules

- Do not add runtime dependencies.
- Keep network, DNS, socket, and subprocess behavior out of the library.
- Add regression tests for every security fix.
- Preserve stable `PYDOMAINCAGE_*` error codes when possible.
- Treat hostile whitespace as input, never as text to trim away silently.
- Keep generated files, bytecode caches, virtual environments, and local
  credentials out of the repository.

## Security reports

Please do not open a public issue for a vulnerability. Use the private contact
process described in `SECURITY.md`.

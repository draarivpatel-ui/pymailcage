# Contributing

Contributions are welcome once the public repository is available.

## Ground rules

- Keep runtime dependencies at zero. Use only the Python standard library.
- Support Python 3.9 through 3.13.
- Keep validation deterministic and offline. Never add DNS or network lookups
  to validators.
- Fail closed on malformed input, but report deliberate policy weaknesses as
  findings rather than crashing.
- Preserve stable `PYMAILCAGE_*` error codes. Add a new code for a new failure
  class instead of reusing an unrelated one.
- Keep immutable public reports tuple-backed and bounded.
- Do not weaken the default policy to silence a finding. Document an explicit
  opt-out when compatibility truly requires one.
- Add regression tests for every security fix and parser change.

## Verification

Before submitting a change, run:

```sh
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The complete suite must pass. New tests should cover both hostile input and
valid input. Repository hygiene tests prohibit bytecode, private local paths,
and build output in tracked files.

## Style

Use standard library type annotations, clear failure codes, bounded parsing,
and small deterministic helpers. Do not use regular expressions with nested
unbounded repetition. Treat all external input as hostile.

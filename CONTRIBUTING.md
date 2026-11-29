# Contributing

1. Branch from `main`: `feature/<what>` or `fix/<what>`. `main` only changes through a pull request.
2. `make install`, make your change, `make check`.
3. A new rule comes with a test that shows what it refuses. A relaxed rule needs a reason in the pull request.
4. The `ci` and `security` checks must be green.

No secrets in the repository, in tests either, not even made-up ones that look real: the secret scan cannot tell the
difference. Tests build secret-looking text from pieces when they run, and make their own keys.

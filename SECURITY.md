# Security

This package is the security boundary for what agents may do. Treat every change to it as a security change.

## What it defends, and how it is tested

| Threat | The rule | Tested with |
|---|---|---|
| A model asks for a tool it should not have | Only tools in the policy file, switched on, are answered with anything but `refuse` | made-up, switched-off and unlisted tools |
| A model is talked into a change by text in a log | A change is never `allow`. It is `ask_a_person` at best | every change tool, and the default pack |
| A change aimed at something critical | Protected names are refused in any argument, any depth, any letter case | nested, padded, capitalised and path forms |
| A policy typo that silently opens or closes something | Unknown settings fail the whole file | six broken files |
| An approval reused for a different call | The token is bound to a SHA-256 fingerprint of the tool and arguments, the run and the tenant | each of the three swapped |
| A forged approval | Ed25519 only. Unsigned, other-key, RSA, and public-key-as-secret tokens are refused | each forgery |
| A stolen approval used later or twice | Five minutes, a token that claims longer is refused, one use | expiry, a one-day token, a second use |
| A tool that makes approvals for itself | Tools hold the public key only | signing with the public key fails |
| A secret reaching a model or the record | Values under secret-like names and text that looks like a key, token or password are dropped | eight kinds, built when the test runs |
| Someone editing the record afterwards | Each entry is hashed with the one before it | edit, removal, swap and a cut-off start |

## What it does not cover

- **The injection filter is a filter.** It catches common wording and will miss clever wording. Rules 1 to 3 in the README
  are what hold when it misses. Do not weaken them because the filter exists.
- **Secret removal is pattern matching.** It cannot recognise a secret that looks like an ordinary word. Tools should not
  read secrets in the first place.
- **A person who approves without reading.** The checks and the risk are there to be shown. This package cannot make anyone read them.
- **The private approval key.** If it leaks, approvals can be forged. Keep it in a secret store, give it to one service, rotate it.
- **A tool that lies about itself.** The verdict trusts the tool's stated `effect`. The tool that makes a change must itself
  demand an approval token, so a wrong label cannot lead to an unapproved change.

## Dependencies

`pydantic`, `PyYAML` (only `safe_load`), `PyJWT` with `cryptography`, and aegis-contracts at a pinned commit. Versions and
checksums are in `requirements.lock`. The weekly security run audits them.

## Reporting a problem

Open a private report under the repository's **Security** tab, "Report a vulnerability". Do not open a public issue.

# Changelog

## 0.1.0

- `policy`: verdicts on tool calls from a policy file, the default pack (reading on, every change off), `aegis-guard validate`.
- `approval`: Ed25519 approval tokens bound to one call, one run, one tenant, five minutes, one use.
- `injection`: the filter from aegis-war-room, returning the shared `Quarantined` shape.
- `redact`: secrets dropped from text and from nested data.
- `audit`: the hash chain and its check.

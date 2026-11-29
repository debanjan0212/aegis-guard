# aegis-guard

Everything in Aegis that says no: the policy engine, the injection filter, approvals, the audit chain and Code Guard. Separate so it can protect other products too, and so changes to it get the closest review.

> **Status: not started.** This repository holds the name for a planned piece of [Aegis](https://github.com/debanjan0212/aegis-war-room).
> Nothing runs from here yet. Today this code lives in `aegis/security/`, `aegis/agents/defender.py`, `aegis/agents/codeguard.py`, the audit functions in `aegis/store.py` and `config/policy.yaml` in aegis-war-room.

Part of the Aegis family: [aegis-war-room](https://github.com/debanjan0212/aegis-war-room) (the orchestrator, and the family's front door) ·
[aegis-web](https://github.com/debanjan0212/aegis-web) (the sign-in console) · [aegis-infra](https://github.com/debanjan0212/aegis-infra) ·
[aegis-deploy](https://github.com/debanjan0212/aegis-deploy) · [aegis-pipelines](https://github.com/debanjan0212/aegis-pipelines). How they fit together:
[debanjan0212.github.io](https://debanjan0212.github.io/architecture/).

## When it starts

| | |
|---|---|
| **Phase** | 2 of the [roadmap](https://github.com/debanjan0212/aegis-war-room/blob/main/docs/ROADMAP.md) |
| **Added when** | A second product (Argus, for example) wants the same guard. |
| **Needs first** | aegis-contracts published. |
| **Publishes** | A Python package, the `aegis-guard` command, and the security workflow that aegis-pipelines calls. |

A repository is added only when its trigger is met: each one costs something to run, to secure and to explain.

## What will live here

```text
aegis-guard/
├── aegis_guard/
│   ├── policy/           the rules engine and the format of a policy file
│   ├── injection/        the filter and its pattern packs
│   ├── approval/         approval tokens: signed, tied to one plan, short-lived, two-person rule
│   ├── audit/            the chained log, its verifier, export
│   ├── codeguard/        the scanners and the report
│   ├── patch/            fix pull requests (phase 2)
│   ├── redteam/          the drill and the growing list of attacks (phase 3)
│   └── compliance/       evidence packs (phase 3)
├── policy-packs/         default.yaml, strict.yaml
└── tests/                every drill is also a test
```

**Open decision.** Whether this repository stays MIT-licensed or becomes private, like each client's configuration.

## Done when

The orchestrator and the executor get every allow-or-refuse answer from this package, and a client's policy file can be checked with `aegis-guard validate` before it is deployed.

## Read more

- The design, step by step: [BLUEPRINT §2.6](https://github.com/debanjan0212/aegis-war-room/blob/main/docs/BLUEPRINT.md#26-aegis-guard-the-defenders-home)
- Where it fits and when: [ROADMAP](https://github.com/debanjan0212/aegis-war-room/blob/main/docs/ROADMAP.md)
- The order the repositories are built in: [BLUEPRINT §3.1](https://github.com/debanjan0212/aegis-war-room/blob/main/docs/BLUEPRINT.md#31-the-order-to-build-in)

MIT licence.

# aegis-guard

Everything in Aegis that says no. An AI model can only *ask* for something. This package decides, in plain code:

| Module | The question it answers |
|---|---|
| `policy.py` | May this tool call run? Allow, ask a person, or refuse |
| `approval.py` | Did a person really say go to exactly this call? |
| `injection.py` | Does this log line read like an order to the model? |
| `redact.py` | Is there a secret in this? Drop it before a model or a record sees it |
| `audit.py` | Has anyone edited the record? |

It is a library and one command. Services import it; it runs no server and keeps no data.

Part of the Aegis family: [aegis-contracts](https://github.com/debanjan0212/aegis-contracts) (the shapes it speaks) ·
[aegis-war-room](https://github.com/debanjan0212/aegis-war-room) (where these rules were first written).

## The three rules that hold even when the model is fooled

1. **A model picks from a list.** A tool that is not in the policy file, or is switched off, is refused. So is a tool the model made up.
2. **A change waits for a person.** Any tool that changes something gets `ask_a_person`, never `allow`, whatever the file says.
3. **The person approves a fingerprint.** The approval token is tied to the exact tool and arguments, one run, one tenant,
   five minutes and one use. The tool that makes the change checks it with a public key and cannot create one.

## Use it in a service

### Before you start

- Python 3.11 or newer.
- `pydantic`, `PyYAML` and `PyJWT[crypto]` in the service's hashed lock file.
- For approvals: an Ed25519 key pair. The private key goes only to the service that talks to people, the public key to the tools.

  ```bash
  openssl genpkey -algorithm ed25519 -out approval-private.pem
  openssl pkey -in approval-private.pem -pubout -out approval-public.pem
  ```

  Keep the private key in a secret store. Never commit either file.

### Do it

1. Pin both packages in the service's `requirements-aegis.txt` and install them after the hashed lock file:

   ```text
   aegis-contracts @ https://github.com/debanjan0212/aegis-contracts/archive/<commit>.tar.gz
   aegis-guard @ https://github.com/debanjan0212/aegis-guard/archive/<commit>.tar.gz
   ```

   ```bash
   pip install --no-deps --no-build-isolation -r requirements-aegis.txt
   ```

2. Ask for a verdict before anything runs, and again right before the tool acts.

   ```python
   from aegis_guard import policy

   rules = policy.load("policy.yaml")  # no path: the default pack, reading on and every change off
   answer = policy.verdict(rules, tool, call)  # tool: what the connector says it is. call: what the model asked for

   if answer.outcome == "refuse":
       ...  # answer.checks says which check failed
   if answer.outcome == "ask_a_person":
       ...  # show answer.checks and answer.risk to an admin
   ```

3. When the person says go, sign. The tool verifies and marks the approval used.

   ```python
   from aegis_guard import approval

   token = approval.sign(private_pem, fingerprint=answer.fingerprint, run_id=run_id, tenant=tenant, approver=caller.subject)

   # in the tool, which holds only the public key and one UsedOnce() for the life of the process
   granted = approval.verify(public_pem, token, fingerprint=policy.fingerprint(call), run_id=run_id, tenant=tenant)
   used.use(granted)
   ```

4. Clean what a tool returns before the model sees it, and before it is stored.

   ```python
   from aegis_guard import injection, redact

   lines, quarantined = injection.quarantine(redact.redact_text(output).splitlines())
   ```

### After

- A call to a tool that is not in the policy comes back `refuse` with the failed check named.
- A change tool never comes back `allow`.
- `approval.verify` raises `NotApproved` for a token made for a different call, an expired one, and a second use.

## Write your own policy

### Before you start

Start from the default pack, [`aegis_guard/packs/default.yaml`](aegis_guard/packs/default.yaml). Decide which
changes you want agents to be able to *propose*, and exactly where.

### Do it

```yaml
tools:
  kubernetes.list_pods: { enabled: true }
  kubernetes.restart_deployment:
    enabled: true
    risk: medium
    allow:
      namespace: [shop, staging]     # the only namespaces it may be asked to touch

protected: [kube-system, argocd, identity, payments-db]   # no change may name these, anywhere in its arguments
```

```bash
aegis-guard validate my-policy.yaml
```

### After

- The command prints `valid` and the counts, and exits 0. Run it in CI on the repository that holds the file.
- A misspelt setting (`enabeld`) is an error. It never quietly becomes "off" or "on".

## Work on this package

```bash
python3 -m venv .venv && . .venv/bin/activate
make install     # exact versions, checked against their checksums, then aegis-contracts at its pinned commit
make check       # lint, the default pack, and the tests
```

## If something goes wrong

| What you see | Why | What to do |
|---|---|---|
| `NOT valid ... Extra inputs are not permitted` | A setting in the policy file is misspelt or not known | Fix the name. The line above the message says which |
| Every call is `refuse` with "on the list and switched on" failed | The tool is missing from the file or has `enabled: false` | Add it, switch it on, run `aegis-guard validate` |
| `refuse` with `'namespace' is a value this tool may use` failed | The argument is not in the tool's `allow` list | Add the value, or the agent asked for something it should not |
| `NotApproved: ... for a different fingerprint` | The call changed after the person approved it | Ask the person again. This is the rule working |
| `NotApproved: ... ExpiredSignatureError` | More than five minutes passed since the go | Ask the person again |
| `NotApproved: ... InvalidKeyError` or `InvalidSignatureError` | The tool holds a public key that does not match the signer's private key | Give the tool the public half of the same pair |

## Not here yet

- The code scanner, the red-team drill and compliance evidence from aegis-war-room. They move in with the agents that use them.
- A rule that the approver must be a different person from the one who asked.
- Remembering used approvals across several copies of a tool. `UsedOnce` lives in one process, so run one copy of a change tool.

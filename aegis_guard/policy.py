"""The rules every tool call must pass, read from a policy file.

The file is the law, not a suggestion to the model. A model can only ask for a tool. This module answers
allow, ask a person, or refuse, and the answer is worked out in code from the file and the call alone.
Use it twice on purpose: once before asking a person, and once more right before the tool runs.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from aegis_contracts import Check, Tool, ToolCall, Verdict
from aegis_contracts.messages import Risk
from pydantic import BaseModel, ConfigDict, ValidationError


class _Strict(BaseModel):
    # A misspelt setting is an error. It must never quietly become the default.
    model_config = ConfigDict(extra="forbid")


class ToolRule(_Strict):
    enabled: bool = False
    risk: Risk | None = None
    # argument name -> the only values it may take. An argument not named here is not restricted.
    allow: dict[str, list[str | int | bool]] = {}


class Policy(_Strict):
    tools: dict[str, ToolRule] = {}
    # Names no change may touch, in any argument, whatever else is allowed.
    protected: list[str] = []


class BadPolicy(Exception):
    """The policy file cannot be read or says something this version does not understand."""


def load(path: str | Path | None = None) -> Policy:
    """Read a policy file. With no path, the default pack shipped in this package: reading on, every change off."""
    try:
        text = Path(path).read_text() if path else resources.files("aegis_guard").joinpath("packs/default.yaml").read_text()
        return Policy.model_validate(yaml.safe_load(text) or {})
    except (OSError, yaml.YAMLError, ValidationError) as err:
        raise BadPolicy(str(err)) from err


def fingerprint(call: ToolCall) -> str:
    """A fingerprint of exactly what would run. A person approves this, not a description of it."""
    core = {"tool": call.tool, "arguments": call.arguments}
    return hashlib.sha256(json.dumps(core, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _names_in(value: Any) -> Iterator[str]:
    """Every name a call mentions, however deeply nested, also split on '/' so 'kube-system/coredns' counts."""
    if isinstance(value, dict):
        for inner in value.values():
            yield from _names_in(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from _names_in(inner)
    elif isinstance(value, str):
        whole = value.strip().lower()
        yield whole
        yield from (part.strip() for part in whole.split("/"))


def _same(value: Any, allowed: Any) -> bool:
    # True == 1 in Python. A policy that allows 1 must not allow True.
    return type(value) is type(allowed) and value == allowed


def verdict(policy: Policy, tool: Tool | None, call: ToolCall) -> Verdict:
    """The answer on one call. `tool` is what the connector says the tool is; None when no such tool exists."""
    rule = policy.tools.get(call.tool)
    known = tool is not None and tool.name == call.tool
    checks = [
        Check(check="The tool exists", ok=known, detail=call.tool),
        Check(check="The tool is on the list and switched on", ok=bool(rule and rule.enabled), detail=call.tool),
    ]
    changes = tool is None or tool.effect == "change"
    if rule:
        for name, allowed in rule.allow.items():
            value = call.arguments.get(name)
            ok = any(_same(value, one) for one in allowed)
            checks.append(Check(check=f"'{name}' is a value this tool may use", ok=ok, detail=repr(value)))
    if changes:
        touched = sorted(set(_names_in(call.arguments)) & {name.lower() for name in policy.protected})
        checks.append(Check(check="Nothing protected is touched", ok=not touched, detail=", ".join(touched) or "nothing"))

    if not all(check.ok for check in checks):
        outcome = "refuse"
    elif changes:
        outcome = "ask_a_person"  # a change never runs on the model's word alone
    else:
        outcome = "allow"
    risk = (rule.risk if rule else None) or ("high" if changes else "none")
    return Verdict(outcome=outcome, risk=risk, fingerprint=fingerprint(call), checks=checks)

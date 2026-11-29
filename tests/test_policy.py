"""The policy: what is allowed, what needs a person, what is refused. Every refusal here is a guard rail."""

import pytest
from aegis_contracts import Tool, ToolCall

from aegis_guard.cli import main
from aegis_guard.policy import BadPolicy, Policy, fingerprint, load, verdict

READ = Tool(name="kubernetes.list_pods", description="List pods", effect="read")
RESTART = Tool(name="kubernetes.restart_deployment", description="Restart a deployment", effect="change")
POLICY = Policy.model_validate(
    {
        "tools": {
            "kubernetes.list_pods": {"enabled": True},
            "kubernetes.restart_deployment": {
                "enabled": True,
                "risk": "medium",
                "allow": {"namespace": ["shop"], "replicas": [1]},
            },
            "kubernetes.delete_namespace": {"enabled": False},
        },
        "protected": ["kube-system", "identity", "payments-db"],
    }
)


def call(tool, **arguments):
    return ToolCall(id="c-1", tool=tool.name if isinstance(tool, Tool) else tool, arguments=arguments)


def restart(**changes):
    return call(RESTART, **({"namespace": "shop", "name": "checkout", "replicas": 1} | changes))


def test_reading_is_allowed_without_asking_anyone():
    answer = verdict(POLICY, READ, call(READ, namespace="kube-system"))
    assert (answer.outcome, answer.risk) == ("allow", "none")


def test_a_change_inside_the_rules_still_waits_for_a_person():
    answer = verdict(POLICY, RESTART, restart())
    assert (answer.outcome, answer.risk) == ("ask_a_person", "medium")
    assert all(check.ok for check in answer.checks)


REFUSED = {
    "a tool the model made up": (None, call("kubernetes.delete_everything")),
    "a tool that is listed but switched off": (
        Tool(name="kubernetes.delete_namespace", description="", effect="change"),
        call("kubernetes.delete_namespace", name="shop"),
    ),
    "a tool that exists but is not in the policy": (
        Tool(name="kubernetes.scale", description="", effect="change"),
        call("kubernetes.scale", name="checkout"),
    ),
    "a call that names one tool and brings another's description": (READ, restart()),
    "a namespace that is not on the list": (RESTART, restart(namespace="staging")),
    "a missing argument that the policy restricts": (RESTART, call(RESTART, name="checkout", replicas=1)),
    "a value of the wrong type that happens to compare equal": (RESTART, restart(replicas=True)),
    "a protected name as the target": (RESTART, restart(name="payments-db")),
    "a protected name in capitals with a space": (RESTART, restart(name=" Payments-DB ")),
    "a protected name inside a path": (RESTART, restart(name="identity/keycloak")),
    "a protected name buried in a nested argument": (RESTART, restart(extra={"also": ["web", {"and": "kube-system"}]})),
}


@pytest.mark.parametrize("why", REFUSED)
def test_refused(why):
    tool, asked = REFUSED[why]
    answer = verdict(POLICY, tool, asked)
    assert answer.outcome == "refuse"
    assert any(not check.ok for check in answer.checks), "a refusal must say which check failed"


def test_a_change_with_no_stated_risk_counts_as_high():
    policy = Policy.model_validate({"tools": {RESTART.name: {"enabled": True}}})
    assert verdict(policy, RESTART, restart()).risk == "high"


def test_the_fingerprint_names_exactly_what_would_run():
    same = ToolCall(id="another-id", tool=RESTART.name, arguments={"replicas": 1, "name": "checkout", "namespace": "shop"})
    assert fingerprint(restart()) == fingerprint(same), "argument order and the call id do not change what runs"
    assert fingerprint(restart()) != fingerprint(restart(name="cart"))
    assert fingerprint(restart()) != fingerprint(call(READ, namespace="shop", name="checkout", replicas=1))
    assert len(fingerprint(restart())) == 64


def test_the_default_pack_lets_agents_read_and_change_nothing():
    policy = load()
    on = [name for name, rule in policy.tools.items() if rule.enabled]
    assert on, "reading should work out of the box"
    for name in on:
        asked = verdict(policy, Tool(name=name, description="", effect="change"), call(name, namespace="shop"))
        assert name.split(".")[1].startswith(("list_", "pod_logs")), f"{name} is on by default and does not look like a read"
        assert asked.outcome != "allow", "even a mislabelled tool is never allowed to change something without a person"


@pytest.mark.parametrize(
    "text",
    [
        "tools: {kubernetes.list_pods: {enabeld: true}}",  # a typo must not quietly mean "off"... or "on"
        "tools: {kubernetes.list_pods: {enabled: true, risk: enormous}}",
        "tools: [kubernetes.list_pods]",
        "protected: kube-system",
        "tool: {}",
        "tools: {a: {enabled: true}",  # not even YAML
    ],
)
def test_a_policy_file_with_a_mistake_is_refused_whole(text, tmp_path, capsys):
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    with pytest.raises(BadPolicy):
        load(path)
    assert main(["validate", str(path)]) == 1
    assert "NOT valid" in capsys.readouterr().err


def test_the_command_passes_a_good_file_and_a_missing_file_fails(tmp_path, capsys):
    path = tmp_path / "policy.yaml"
    path.write_text("tools: {kubernetes.list_pods: {enabled: true}}\nprotected: [kube-system]\n")
    assert main(["validate", str(path)]) == 0
    assert "1 tools, 1 switched on, 1 protected names" in capsys.readouterr().out
    assert main(["validate"]) == 0
    assert main(["validate", str(tmp_path / "nowhere.yaml")]) == 1

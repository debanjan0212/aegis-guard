"""The `aegis-guard` command. Today it does one thing: check a policy file before it is deployed."""

from __future__ import annotations

import argparse
import sys

from .policy import BadPolicy, load


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="aegis-guard", description="Check the rules agents run under.")
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="check a policy file; exits 1 when it is not valid")
    validate.add_argument("file", nargs="?", help="the policy file. Leave out to check the default pack")
    args = parser.parse_args(argv)

    name = args.file or "the default pack"
    try:
        policy = load(args.file)
    except BadPolicy as why:
        print(f"{name}: NOT valid\n{why}", file=sys.stderr)
        return 1
    on = [tool for tool, rule in policy.tools.items() if rule.enabled]
    print(f"{name}: valid. {len(policy.tools)} tools, {len(on)} switched on, {len(policy.protected)} protected names.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

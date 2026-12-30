#!/usr/bin/env python3
"""Find risky SSH, TLS, AWS access (IAM) and AWS network (VPC) settings.

It only reads. It never changes a setting, and it needs nothing beyond Python.
The ssh, iam and vpc checks work on a file and send nothing over the internet.
See app/README.md for how to make each file.

Exit code: 0 no problems found, 1 problems found, 2 the check could not run.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ANYWHERE = {"0.0.0.0/0", "::/0"}
WEB_PORTS = {80, 443}

# Setting: (safe values, what sshd does when it is not set, why it matters)
SSH_RULES = {
    "passwordauthentication": ({"no"}, "yes", "Attackers can guess passwords. Use keys."),
    "kbdinteractiveauthentication": ({"no"}, "yes", "This can let passwords back in."),
    "permitrootlogin": ({"no"}, "prohibit-password", "Sign in as a normal user and use sudo."),
    "permitemptypasswords": ({"no"}, "no", "Accounts with no password could sign in."),
    "x11forwarding": ({"no"}, "no", "Most servers don't need it."),
}


class CannotCheck(Exception):
    """The input is missing, unreadable or not the expected kind of file."""


def as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def check_ssh(text):
    """Check the output of `sshd -T`."""
    settings = {}
    for line in text.splitlines():
        words = line.split()
        if len(words) < 2 or words[0].startswith("#"):
            continue
        if words[0].lower() in ("include", "match"):
            raise CannotCheck("this looks like sshd_config itself, which can hide settings "
                              "in other files. Use the output of: sudo sshd -T")
        settings.setdefault(words[0].lower(), words[1].lower())  # sshd keeps the first
    if not settings.keys() & SSH_RULES.keys():
        raise CannotCheck("no SSH server settings found. Use the output of: sudo sshd -T")

    problems = []
    for name, (safe, default, why) in SSH_RULES.items():
        value = settings.get(name, default)
        if value not in safe:
            source = "is" if name in settings else "is not set, so it is"
            problems.append(f"{name} {source} '{value}'. {why}")
    return problems


def is_public(principal):
    if isinstance(principal, dict):
        return "*" in as_list(principal.get("AWS"))
    return principal == "*"


def check_iam(policy):
    """Check one IAM policy document, bare or as `aws iam get-policy-version` wraps it."""
    if isinstance(policy, dict) and isinstance(policy.get("PolicyVersion"), dict):
        policy = policy["PolicyVersion"].get("Document")
    if not isinstance(policy, dict) or "Statement" not in policy:
        raise CannotCheck("no 'Statement' found. Use the JSON of a single policy.")

    problems = []
    for number, item in enumerate(as_list(policy["Statement"]), 1):
        if not isinstance(item, dict):
            raise CannotCheck(f"statement {number} is not valid")
        if item.get("Effect") != "Allow":
            continue
        where = f"Statement {item.get('Sid') or number}"
        actions = [str(a).lower() for a in as_list(item.get("Action"))]
        everything = "*" in as_list(item.get("Resource"))

        if "*" in actions or "*:*" in actions:
            problems.append(f"{where} allows every action. List only the ones needed.")
        for action in actions:
            if action.endswith(":*") and action != "*:*":
                problems.append(f"{where} allows everything in '{action[:-2]}'. "
                                "List only the actions needed.")
        if "NotAction" in item:
            problems.append(f"{where} uses NotAction with Allow, which allows everything "
                            "not listed, including future AWS actions.")
        if "NotResource" in item:
            problems.append(f"{where} uses NotResource with Allow, which covers everything "
                            "not listed.")
        if "iam:passrole" in actions and everything:
            problems.append(f"{where} can pass any role to a service, which can lead to "
                            "admin access. Name the role.")
        if is_public(item.get("Principal")):
            extra = " Check that its Condition limits who." if item.get("Condition") else ""
            problems.append(f"{where} lets anyone in the world in.{extra}")
        if "NotPrincipal" in item:
            problems.append(f"{where} uses NotPrincipal with Allow, which lets in everyone "
                            "not listed.")
    return problems


def check_vpc(data):
    """Check the output of `aws ec2 describe-security-groups`."""
    if not isinstance(data, dict) or not isinstance(data.get("SecurityGroups"), list):
        raise CannotCheck("no 'SecurityGroups' found. Use the output of: "
                          "aws ec2 describe-security-groups --output json")

    problems = []
    for group in data["SecurityGroups"]:
        name = f"{group.get('GroupName', 'unnamed')} ({group.get('GroupId', 'no id')})"
        for rule in group.get("IpPermissions", []):
            sources = {r.get("CidrIp") for r in rule.get("IpRanges", [])}
            sources |= {r.get("CidrIpv6") for r in rule.get("Ipv6Ranges", [])}
            if not sources & ANYWHERE:
                continue
            protocol = str(rule.get("IpProtocol"))
            if protocol == "-1":
                problems.append(f"{name} is open to the whole internet on every port.")
                continue
            if protocol not in ("tcp", "udp"):
                continue  # Ping and similar have types, not ports.
            first, last = rule.get("FromPort", 0), rule.get("ToPort", 65535)
            if first == last and first in WEB_PORTS:
                continue
            ports = f"port {first}" if first == last else f"ports {first} to {last}"
            problems.append(f"{name} is open to the whole internet on {protocol} {ports}. "
                            "Limit it to the addresses that need it.")
    return problems


def read(path):
    try:
        return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as error:
        raise CannotCheck(f"cannot read {path}: {error}") from error


def read_json(path):
    try:
        return json.loads(read(path))
    except json.JSONDecodeError as error:
        raise CannotCheck(f"{path} is not valid JSON: {error}") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description="Find risky SSH, TLS, IAM and VPC settings.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("ssh", "output of: sudo sshd -T"),
                            ("iam", "JSON file of one IAM policy"),
                            ("vpc", "output of: aws ec2 describe-security-groups --output json")):
        commands.add_parser(name, help=help_text).add_argument("file", help="use - for piped input")
    commands.add_parser("tls", help="check a website you run").add_argument("host")
    args = parser.parse_args(argv)

    if args.command == "tls":
        if args.host.startswith("-"):
            parser.error("host cannot start with -")
        script = Path(__file__).resolve().parent.parent / "tls" / "check-tls.sh"
        return subprocess.run(["bash", str(script), args.host], check=False).returncode

    try:
        if args.command == "ssh":
            problems = check_ssh(read(args.file))
        elif args.command == "iam":
            problems = check_iam(read_json(args.file))
        else:
            problems = check_vpc(read_json(args.file))
    except CannotCheck as error:
        print(f"CANNOT CHECK  {error}", file=sys.stderr)
        return 2

    for problem in problems:
        print(f"PROBLEM  {problem}")
    if not problems:
        print("OK       None of the problems this tool looks for were found.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

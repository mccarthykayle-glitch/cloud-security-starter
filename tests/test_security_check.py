"""Tests for app/security_check.py. Every example here is made up."""
import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))
import security_check as sc  # noqa: E402

SAFE_SSH = ("passwordauthentication no\nkbdinteractiveauthentication no\n"
            "permitrootlogin no\npermitemptypasswords no\nx11forwarding no\n")


def allow(**fields):
    return {"Version": "2012-10-17", "Statement": {"Effect": "Allow", **fields}}


def group(protocol, first=None, last=None, v4=None, v6=None):
    rule = {"IpProtocol": protocol,
            "IpRanges": [{"CidrIp": v4}] if v4 else [],
            "Ipv6Ranges": [{"CidrIpv6": v6}] if v6 else []}
    if first is not None:
        rule |= {"FromPort": first, "ToPort": last}
    return {"SecurityGroups": [{"GroupName": "g", "GroupId": "sg-1", "IpPermissions": [rule]}]}


class Ssh(unittest.TestCase):
    def test_safe(self):
        self.assertEqual(sc.check_ssh(SAFE_SSH), [])

    def test_each_unsafe_value(self):
        for name in sc.SSH_RULES:
            with self.subTest(name):
                self.assertEqual(len(sc.check_ssh(SAFE_SSH.replace(f"{name} no", f"{name} yes"))), 1)

    def test_missing_setting_uses_default(self):
        self.assertIn("not set", sc.check_ssh("permitrootlogin no\n")[0])

    def test_first_value_wins(self):
        self.assertEqual(sc.check_ssh(SAFE_SSH + "passwordauthentication yes\n"), [])

    def test_refuses_what_it_cannot_judge(self):
        for text in ("", "hello world", "Include /etc/x\n" + SAFE_SSH, SAFE_SSH + "Match User a\n"):
            with self.subTest(text), self.assertRaises(sc.CannotCheck):
                sc.check_ssh(text)


class Iam(unittest.TestCase):
    def test_safe(self):
        policy = allow(Action="s3:GetObject", Resource="arn:aws:s3:::example/*")
        self.assertEqual(sc.check_iam(policy), [])
        self.assertEqual(sc.check_iam({"PolicyVersion": {"Document": policy}}), [])

    def test_deny_is_not_a_problem(self):
        self.assertEqual(sc.check_iam({"Statement": [{"Effect": "Deny", "Action": "*"}]}), [])

    def test_unsafe(self):
        for policy in (
            allow(Action="*", Resource="*"),
            allow(Action=["s3:*"], Resource="*"),
            allow(NotAction="iam:*", Resource="*"),
            allow(Action="s3:GetObject", NotResource="arn:aws:s3:::a/*"),
            allow(Action="iam:PassRole", Resource="*"),
            allow(Action="sts:AssumeRole", Principal="*"),
            allow(Action="sts:AssumeRole", Principal={"AWS": ["*"]}),
            allow(Action="sts:AssumeRole", NotPrincipal={"AWS": "x"}),
        ):
            with self.subTest(policy):
                self.assertEqual(len(sc.check_iam(policy)), 1)

    def test_not_a_policy(self):
        for value in ({}, [], "x", {"Statement": ["x"]}):
            with self.subTest(value), self.assertRaises(sc.CannotCheck):
                sc.check_iam(value)


class Vpc(unittest.TestCase):
    def test_safe(self):
        for data in (group("tcp", 443, 443, v4="0.0.0.0/0"), group("tcp", 22, 22, v4="203.0.113.10/32"),
                     group("icmp", 8, -1, v4="0.0.0.0/0"), {"SecurityGroups": []}):
            with self.subTest(data):
                self.assertEqual(sc.check_vpc(data), [])

    def test_unsafe(self):
        for data in (group("tcp", 22, 22, v4="0.0.0.0/0"), group("tcp", 22, 22, v6="::/0"),
                     group("-1", v4="0.0.0.0/0"), group("tcp", 80, 443, v4="0.0.0.0/0")):
            with self.subTest(data):
                self.assertEqual(len(sc.check_vpc(data)), 1)

    def test_wrong_file(self):
        with self.assertRaises(sc.CannotCheck):
            sc.check_vpc({"Vpcs": []})


class CommandLine(unittest.TestCase):
    def run_app(self, kind, text):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "input")
            path.write_text(text)
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return sc.main([kind, str(path)])

    def test_exit_codes(self):
        self.assertEqual(self.run_app("ssh", SAFE_SSH), 0)
        self.assertEqual(self.run_app("iam", json.dumps(allow(Action="*", Resource="*"))), 1)
        self.assertEqual(self.run_app("vpc", "not json"), 2)


if __name__ == "__main__":
    unittest.main()

import subprocess
import sys
from pathlib import Path

import pytest

from netscaler_review.check import check, check_version, options, parse

BETTER = Path("examples/better.conf").read_text()


def found(text):
    return [message for severity, _, message in check(text)[0] if severity in ("high", "medium")]


def test_better_example_is_clean():
    assert check(BETTER)[0] == []


@pytest.mark.parametrize("line,flagged", [
    ("#NS14.1 Build 73.63", True), ("#NS14.1 Build 73.64", False), ("#NS14.1 Build 80.1", False),
    ("#NS13.1 Build 64.42", True), ("#NS13.1 Build 64.43", False),
    ("#NS13.1 Build 37.295", True), ("#NS13.1 Build 37.296", False),
    ("#NS13.0 Build 92.31", True), ("", True), (None, True),
])
def test_versions(line, flagged):
    assert bool(check_version(line)) is flagged


@pytest.mark.parametrize("line,expected", [
    ("set ssl vserver lb_portal -tls1 ENABLED", "TLS 1.0 is on"),
    ("set ssl vserver gw_remote -ssl3 ENABLED", "SSL 3.0 is on"),
    ("bind ssl vserver lb_portal -cipherName DEFAULT", "DEFAULT cipher group"),
    ("bind ssl vserver lb_portal -cipherName SSL3-RC4-SHA", "weak cipher"),
    ("add ns ip 192.0.2.21 255.255.255.0 -mgmtAccess ENABLED -gui SECUREONLY", "allows management"),
    ("set ns ip 192.0.2.10 -mgmtAccess ENABLED -gui SECUREONLY -telnet ENABLED", "telnet is on"),
    ("set ns ip 192.0.2.10 -mgmtAccess ENABLED", "plain HTTP"),
    ("add authentication ldapAction old -serverIP 192.0.2.3", "without encryption"),
    ("set vpn vserver gw_remote -authentication OFF", "authentication is off"),
    ("add snmp community public ALL", "well-known community"),
])
def test_each_problem(line, expected):
    messages = found(f"{BETTER}\n{line}\n")
    assert len(messages) == 1 and expected in messages[0]


@pytest.mark.parametrize("start,expected", [
    ("add audit", "remote syslog"), ("set system parameter", "strong passwords"),
])
def test_missing_settings(start, expected):
    text = "\n".join(line for line in BETTER.splitlines() if not line.startswith(start))
    assert expected in found(text)[0]


def test_defaults_are_reported_as_unknown_not_as_safe():
    text = BETTER.replace("set ssl vserver lb_portal -tls1 DISABLED -tls11 DISABLED -HSTS ENABLED", "")
    assert sum("default for your build" in m for m in found(text)) == 2


def test_profile_is_pointed_out():
    text = BETTER.replace("set ssl vserver lb_portal -tls1 DISABLED -tls11 DISABLED -HSTS ENABLED",
                          "set ssl vserver lb_portal -sslProfile corp_tls")
    assert [f[0] for f in check(text)[0]] == ["info"]


def test_secrets_are_never_printed():
    text = BETTER + "\nadd authentication ldapAction x -serverIP 192.0.2.3 -ldapBindDnPassword SECRETVALUE -encrypted\n"
    assert "SECRETVALUE" not in str(check(text))


def test_parsing():
    version, commands = parse('#NS14.1 Build 1.2\nadd lb vserver "my site" SSL\nset x "broken\n')
    assert version and commands[0][3] == "my site" and len(commands) == 2
    assert options(["-a", "-b", "2", "-C", "3"]) == {"a": "", "b": "2", "c": "3"}


def test_command_line(tmp_path):
    def cli(path):
        return subprocess.run([sys.executable, "-m", "netscaler_review", str(path)], capture_output=True, text=True).returncode
    empty = tmp_path / "empty.conf"
    empty.write_text("# nothing\n")
    assert [cli("examples/weak.conf"), cli("examples/better.conf"), cli(empty), cli("missing")] == [1, 0, 2, 2]

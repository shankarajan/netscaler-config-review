"""Review a saved NetScaler configuration (ns.conf) for weak settings. Works offline."""

import re
import shlex

# Oldest builds that fix the bulletins of December 10, 2026 (CTX697390).
# This is a floor on that date. Always compare with the newest bulletin.
FLOOR = {("14.1", False): (73, 64), ("13.1", False): (64, 43), ("13.1", True): (37, 296)}
WEAK_CIPHERS = ("RC4", "3DES", "DES-CBC", "EXP", "NULL", "MD5", "ADH")


def parse(text):
    """Return (version line, list of commands). Each command is a list of words."""
    version, commands = None, []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#NS"):
            version = version or line
        elif line and not line.startswith("#"):
            try:
                commands.append(shlex.split(line))
            except ValueError:
                commands.append(line.split())
    return version, commands


def options(words):
    """Turn `-name value` pairs into a dictionary with lower-case names."""
    found = {}
    for i, word in enumerate(words):
        if re.match(r"-[A-Za-z]", word):
            following = words[i + 1] if i + 1 < len(words) else ""
            found[word[1:].lower()] = "" if re.match(r"-[A-Za-z]", following) else following
    return found


def check_version(line):
    match = re.match(r"#NS(\d+\.\d+) Build (\d+)\.(\d+)", line or "")
    if not match:
        return ("medium", "version", "not found in the file, so check the build by hand")
    branch, build = match[1], (int(match[2]), int(match[3]))
    # On 13.1, build 37 is the FIPS and NDcPP line.
    floor = FLOOR.get((branch, branch == "13.1" and build[0] == 37))
    name = f"{branch}-{build[0]}.{build[1]}"
    if not floor:
        return ("high", "version", f"{name} is not on a branch covered by the December 2026 fixes")
    if build < floor:
        return ("high", "version", f"{name} is older than {branch}-{floor[0]}.{floor[1]}, the December 2026 security fix")
    return None


def check(text):
    """Return (findings, counts). Findings are (severity, item, text). Secrets are never included."""
    version, commands = parse(text)
    if not commands:
        raise ValueError("no configuration commands found")
    findings = [f for f in [check_version(version)] if f]
    add = lambda severity, item, message: findings.append((severity, item, message))
    starts = lambda *words: [c for c in commands if [w.lower() for w in c[:len(words)]] == list(words)]

    # Virtual servers that end TLS
    servers = {}
    for kind in ("lb", "cs", "vpn", "authentication"):
        for c in starts("add", kind, "vserver"):
            if len(c) > 4 and c[4].upper() in ("SSL", "SSL_TCP"):
                servers[c[3]] = {"kind": kind, "tls": {}, "ciphers": []}
    for c in starts("set", "ssl", "vserver"):
        if len(c) > 3 and c[3] in servers:
            servers[c[3]]["tls"].update(options(c[4:]))
    for c in starts("bind", "ssl", "vserver"):
        if len(c) > 3 and c[3] in servers and "ciphername" in options(c[4:]):
            servers[c[3]]["ciphers"].append(options(c[4:])["ciphername"])
    for name, server in servers.items():
        tls = server["tls"]
        if "sslprofile" in tls:
            add("info", name, f"uses SSL profile {tls['sslprofile']}, so review that profile too")
        else:
            for key, label in (("ssl3", "SSL 3.0"), ("tls1", "TLS 1.0"), ("tls11", "TLS 1.1")):
                value = tls.get(key, "").upper()
                if value == "ENABLED":
                    add("high", name, f"{label} is on")
                elif not value and key != "ssl3":
                    add("medium", name, f"{label} is not switched off in the file, so the default for your build applies")
            if tls.get("hsts", "").upper() != "ENABLED":
                add("low", name, "HSTS is not on")
        for cipher in server["ciphers"]:
            if cipher.upper() == "DEFAULT":
                add("medium", name, "uses the DEFAULT cipher group. Bind a group you chose")
            elif any(weak in cipher.upper() for weak in WEAK_CIPHERS):
                add("high", name, f"weak cipher {cipher}")

    # Management access
    for c in starts("add", "ns", "ip") + starts("set", "ns", "ip"):
        opts, address = options(c[3:]), c[3] if len(c) > 3 else "?"
        managed = opts.get("mgmtaccess", "").upper() == "ENABLED"
        if managed and c[0].lower() == "add":
            add("high", address, "allows management. Confirm that it is not reachable from users or the internet")
        for service in ("telnet", "ftp"):
            if managed and opts.get(service, "").upper() == "ENABLED":
                add("high", address, f"{service} is on")
        if managed and opts.get("gui", "").upper() != "SECUREONLY":
            add("medium", address, "the web console may also answer on plain HTTP. Use -gui SECUREONLY")

    # Sign-in
    for c in starts("add", "authentication", "ldapaction"):
        security = options(c[4:]).get("sectype", "PLAINTEXT").upper()
        if security == "PLAINTEXT":
            add("high", c[3], "LDAP sends passwords without encryption. Use -secType SSL or TLS")
    for c in starts("set", "vpn", "vserver") + starts("add", "vpn", "vserver"):
        if options(c[4:]).get("authentication", "").upper() == "OFF":
            add("high", c[3], "Gateway authentication is off")
    for c in starts("add", "snmp", "community"):
        if len(c) > 3 and c[3].lower() in ("public", "private"):
            add("high", "snmp", "uses a well-known community name")

    # Records and time
    if not starts("add", "audit", "syslogaction"):
        add("medium", "logging", "no remote syslog server, so an attacker could erase the only copy")
    if not starts("add", "ntp", "server"):
        add("low", "time", "no NTP server, so log times cannot be trusted")
    if not options(sum(starts("set", "system", "parameter"), [])).get("strongpassword"):
        add("medium", "passwords", "strong passwords are not required for administrators")

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(findings, key=lambda f: (order[f[0]], f[1])), {"commands": len(commands), "tls": len(servers)}

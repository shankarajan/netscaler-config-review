# netscaler-config-review

[![tests](https://github.com/shankarajan/netscaler-config-review/actions/workflows/tests.yml/badge.svg)](https://github.com/shankarajan/netscaler-config-review/actions/workflows/tests.yml)

NetScaler sits at the edge of many Citrix estates, in front of every remote user. This tool reads a saved copy of its configuration and lists what to fix, starting with the worst. It never connects to the appliance.

**Jump to:** [Start](#start) · [Use cases](#use-cases) · [Architecture](#architecture) · [What it checks](#what-it-checks) · [Handle the file safely](#handle-the-file-safely) · [Beyond the file](#what-the-file-cannot-tell-you) · [Limits](#assumptions-and-limits) · [Vendor documentation](#vendor-documentation)

## Start

Requires Python 3.11 or later and has no dependencies.

```bash
git clone https://github.com/shankarajan/netscaler-config-review.git
cd netscaler-config-review
python -m netscaler_review examples/weak.conf
```

```text
Commands read: 10  TLS virtual servers: 2  Findings: 12
  high   192.0.2.20: allows management. Confirm that it is not reachable from users or the internet
  high   192.0.2.20: telnet is on
  high   lb_portal: TLS 1.0 is on
  high   ldap_corp: LDAP sends passwords without encryption. Use -secType SSL or TLS
  high   snmp: uses a well-known community name
  high   version: 13.1-58.32 is older than 13.1-64.43, the December 2026 security fix
  medium 192.0.2.20: the web console may also answer on plain HTTP. Use -gui SECUREONLY
  medium lb_portal: uses the DEFAULT cipher group. Bind a group you chose
  medium logging: no remote syslog server, so an attacker could erase the only copy
  medium passwords: strong passwords are not required for administrators
  low    lb_portal: HSTS is not on
  low    time: no NTP server, so log times cannot be trusted
```

Compare it with `examples/better.conf`, the same setup after the fixes.

## Use cases

**1. You inherit an estate nobody documented.** Run the tool on each saved configuration. The list shows which appliance to look at first, before you change anything.

**2. Before and after an upgrade.** Save the output before you start, and compare it afterwards. A new line means something changed that you did not intend.

**3. A new security bulletin.** The version line shows which appliances are behind the December 2026 fixes. For a newer bulletin, update `FLOOR` in `check.py`. It is one line.

**4. Evidence for an audit.** Keep the output with its date. It supports secure configuration and encryption in transit in [compliance-evidence-map](https://github.com/shankarajan/compliance-evidence-map).

**5. High availability pairs.** Check both nodes. The secondary is often on an older build, and it becomes your front door during a failover.

**6. Moving to the License Activation Service.** File-based licensing ended on April 15, 2026. Citrix lists 14.1-51.80, 13.1-60.29 and 13.1-37.247 FIPS as the first NetScaler builds that support the new service. The version line shows where you are, but security fixes need a newer build than that.

**7. Remote access for contractors.** Use the TLS, LDAP and Gateway findings as the first half of the review. For session policies, StoreFront and Citrix versions, see the [Citrix use cases](https://github.com/shankarajan/enterprise-ops-skills/blob/main/examples/citrix-use-cases.md).

## Architecture

![Workflow from a NetScaler appliance, through a saved configuration and a review, to fixes](docs/architecture.svg)

Open and edit in draw.io: [architecture](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fnetscaler-config-review%2Fmain%2Fdocs%2Farchitecture.drawio) · [workflow](https://app.diagrams.net/#Uhttps%3A%2F%2Fraw.githubusercontent.com%2Fshankarajan%2Fnetscaler-config-review%2Fmain%2Fdocs%2Fworkflow.drawio)

![The review cycle, as a flowchart](docs/workflow.svg)

## What it checks

| Area | Finding | Why it matters |
|---|---|---|
| Version | Older than the fix, or a branch without one | NetScaler flaws are often attacked soon after they are published |
| TLS | SSL 3.0, TLS 1.0 or TLS 1.1 on, or not stated | Old versions fail audits and weaken every session |
| Ciphers | RC4, 3DES, export or null ciphers, or the DEFAULT group | The weakest offered cipher sets the level |
| Management | Extra addresses that allow management, telnet, FTP, plain HTTP | The console must be reachable only from an administration network |
| Sign-in | LDAP without encryption, Gateway authentication off | Passwords would cross the network in the clear |
| SNMP | Community called public or private | Anyone can guess it |
| Records | No remote syslog, no time source | Without them, an incident cannot be reconstructed |
| Administrators | Strong passwords not required | Local accounts are the last line of defense |

| Exit code | Meaning |
|---|---|
| 0 | Nothing high or medium |
| 1 | At least one high or medium finding |
| 2 | The file could not be read, or has no commands |

## Handle the file safely

`ns.conf` contains addresses, server names, and encrypted passwords and keys. Treat it as a secret.

- Copy it over SSH, to a computer you trust.
- Never upload it to a website or paste it into a public chat or issue.
- The output leaves out passwords and keys, but it does show object names and addresses.
- Delete the copy when you finish.

## What the file cannot tell you

- [ ] **Was it already attacked?** Updating closes the hole, but does not remove an intruder. Follow the steps in the vendor bulletin, including ending active sessions where it says so.
- [ ] Is the management address reachable from the internet? Test it from outside.
- [ ] Are there unknown local accounts, scheduled jobs or changed files on the appliance?
- [ ] Do users sign in with more than a password? Check the authentication policies.
- [ ] Is the SDX management service (SVM) updated as well? It is a separate update.
- [ ] Do published Citrix desktops limit clipboard, drive and printer sharing?

## Assumptions and limits

- The version floor is from December 10, 2026. Passing it does not mean you are up to date today.
- The FIPS build of 14.1 is compared with the ordinary 14.1 build, because the two cannot be told apart from the version line.
- If a setting is missing from the file, the default depends on your build and on whether SSL profiles are used. The tool says so instead of guessing.
- SSL profiles, admin partitions, nFactor flows and Web App Firewall rules are not analyzed.
- Written from vendor documentation and tested with made-up files, not yet with a production configuration.

## File tree

```text
netscaler-config-review/
├── netscaler_review/
│   ├── check.py        reads the file and applies the rules
│   └── __main__.py     the command line
├── examples/           one weak and one better configuration
├── tests/test_netscaler.py
├── docs/               diagrams, as images and editable draw.io files
└── LICENSE
```

Run the tests with `python -m pip install pytest` and `python -m pytest`.

## Vendor documentation

| Topic | Source |
|---|---|
| Hardening | [NetScaler secure deployment guide](https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/deployment-guidelines.html) |
| Network and console | [Network security](https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/configuration-guidelines/network-security.html) |
| Accounts | [System and user accounts](https://docs.netscaler.com/en-us/netscaler-adc-secure-deployment/administration-and-management/system-and-user-accounts) |
| Management access | [Restrict management with ACLs](https://support.citrix.com/external/article/CTX228148/how-to-restrict-netscaler-management-int.html) |
| New bulletins | [Citrix support](https://support.citrix.com), bulletin CTX697390 and later |

## Related projects

- [certificate-47-day-readiness](https://github.com/shankarajan/certificate-47-day-readiness): the certificates on those virtual servers
- [enterprise-ops-skills](https://github.com/shankarajan/enterprise-ops-skills): review a Citrix or NetScaler design with Claude or Copilot

## Questions and contributions

Issues and pull requests are welcome. **Never attach a real configuration.** If this helped you, a star helps others find it.

## License and trademarks

[MIT](LICENSE). This is an independent project, not affiliated with or endorsed by Citrix, NetScaler or Cloud Software Group. Diagrams were made with draw.io. Product names and icons belong to their owners.

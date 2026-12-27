# Pi Baseline

A local, read-only security **snapshot and configuration-drift checker** for Raspberry Pi OS and Debian. It gathers a small set of useful security observations without installing packages, modifying configuration, requesting elevation, or contacting external services. It is not a penetration test, vulnerability scanner, or security certification.

Designed for Raspberry Pi OS Bookworm/Trixie and Debian Bookworm/Trixie; Python 3.10+ and standard Linux tools. The CLI has no Python package dependencies. `apt`, `ss` (iproute2), `sshd` (OpenSSH server), and `nft` (nftables) are optional observations: if inaccessible or unavailable, their checks are **unknown**, not assumed safe. Other distributions may work but are not validated.

## Run

Clone or download this repository, review the script, then:

```sh
chmod +x pi-baseline
./pi-baseline --help
./pi-baseline audit
./pi-baseline audit --json
```

No setup daemon, API key, scan target, network traffic, or account login is required. The entry point does not run `sudo`. An ordinary user may not be permitted to inspect firewall rules or OpenSSH effective defaults. Treat those unknowns as a reason to review them locally with an authorized administrator, not a reason to bypass permissions.

## What it checks

| Check | Observation | Limits |
|---|---|---|
| Operating system | Distribution ID, release/codename, architecture, whether device-tree model identifies a Pi | No remote support-status query; being a recognized release is not proof of active security support. |
| Updates | Count from local APT upgradable package listings; cache-age estimate from periodic success stamp or oldest available Release metadata mtime | No update/download; no package names, repository URLs or security-update classification. Recent metadata is only an estimate; seven days marks it stale. |
| Listening services | Local TCP/UDP bind protocol, port and broad address scope (loopback/non-loopback/wildcard/unknown) | No IPs, process names, service scans or assertion that these ports are externally reachable. Other namespaces are not covered. |
| SSH | Effective global default settings reported by `sshd -T` when permitted | No host keys, usernames, credentials or access lists read into the report. Match blocks, individual keys and per-connection restrictions require manual review. |
| Firewall | nftables input base-chain family/policy and aggregate rule count | No individual rules, interface/IP addresses, chain names or packet capture. Presence of default-drop chains does not guarantee safety; rule-based drops, iptables-legacy and other managers are not assessed. |
| Accounts | Counts of local UID-zero entries, sudo/wheel members and non-system interactive-shell entries | No names, home paths or password hashes. External identity providers, sudoers rules and authorized keys are not assessed. |

States: **attention** means review a potential risk or change; **unknown** means the observation could not be trusted; **info** records evidence without certifying safety. Severity is a prioritization hint rather than a CVSS score. The program deliberately does not label a whole system “secure.”

## Store a baseline and compare later

```sh
mkdir -m 700 pi-private-reports
./pi-baseline audit --json --save pi-private-reports/baseline.json
# On a later day, after maintenance or a configuration change:
./pi-baseline audit --json --save pi-private-reports/current.json
./pi-baseline diff pi-private-reports/baseline.json pi-private-reports/current.json
./pi-baseline diff pi-private-reports/baseline.json pi-private-reports/current.json --json
```

Choose unique filenames. The script creates a new report only when `--save` is explicitly supplied, with owner-only permissions (0600 or more restrictive); it refuses an existing path, including a symlink, and does not create directories for you. Keep the reports in a private directory: although raw addresses, usernames and credentials are omitted, ports and system configuration are sensitive. Never commit local audit reports to a public repository.

Diff compares each tracked check's state, severity and observed facts; it lists changed fact names (not raw prior values). The timestamp and numeric metadata age are excluded to reduce daily noise; freshness-category changes still count. Comparing checks from different machines or privilege levels can create misleading changes. Use the same machine, account permissions and tool version.

Exit status: 0 normal completion, including attention/unknown findings; 1 only when `audit --fail-on-attention` finds attention or `diff --fail-on-change` finds drift; 2 malformed arguments, invalid/unreadable snapshots or failed explicit save. Unknown is not automatically treated as a passing security review; inspect it.

## Recommendations are advisory

The tool prints suggestions but never executes them. For example, inspect `ss -lntu`, ask a trusted administrator to review `nft list ruleset`, and review the system's current trusted update source. If you choose to refresh APT manually, `sudo apt update` contacts your configured repositories; the auditor does not. When changing SSH settings, establish alternate access and verify a new login before closing the current session. Do not blindly apply a firewall or hardening script.

All command invocations use fixed standard binary directories, no shell, a bounded timeout and no command stderr in output. This is not a defense against a compromised operating system or malicious locally installed utilities.

## Test

```sh
python3 -m unittest discover -s tests -v
```

Tests include synthetic OS, APT, socket, SSH, nftables and account observations, redaction, exclusive private snapshot save, drift and the real executable's read-only audit and diff. The actual Linux entrypoint is also exercised in CI. Physical Pi hardware, its network environment and root-only configurations require verification on the intended deployment. No test needs a network scan, mailbox, real user data or hardware-specific secrets.

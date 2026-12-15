# UBX ContraScan

**See what your network exposes, to the internet and on the inside, and which of it attackers are using right now.**

![ContraScan](docs/screenshots/findings.png)

ContraScan is a free exposure scanner from [UBX Cloud](https://ubxcloud.com) for Windows. It checks the addresses you own, from your public IP to the local network your PC is on, tells you which open services match flaws under active attack this week, and hands you a short fix plan. It is read-only: it never sends exploit traffic and never changes a target.

The source is published so you can see exactly what it does.

## Quick start

Download `UBX-ContraScan-<version>-win-x64.zip` from [Releases](../../releases) and unzip it. There is no installer.

The programs are not code signed yet, so Windows marks the download as coming from the internet and may refuse to start it. Before you unzip, right click the zip, choose **Properties**, tick **Unblock** and press OK (or run `Unblock-File` on it in PowerShell). Check the download against the SHA-256 on the release page first.

> **Get it only here or from [ubxcloud.com](https://ubxcloud.com/resources/tools/contrascan/).** Look-alike download sites for popular network scanners, pushed up search results with ads, have been used to plant backdoors on IT staff's PCs. Compare the programs with `SHA256SUMS.txt` in the zip.

**Desktop app:** run `ContraScan.exe`.

1. Accept the terms. ContraScan looks up the public address of your connection and checks for new threat definitions (both can be unticked).
2. Choose **My public IP**, **My network block**, **My local network**, or type other addresses.
3. Tick *These addresses are mine, or I have written permission to scan them.*
4. Press **Scan**.

**Command line:**

```
contrascan-cli scan --my-ip --i-am-authorized --out reports
contrascan-cli scan --my-lan --i-am-authorized --out reports     # the local network this PC is on
contrascan-cli scan -t 198.51.100.0/24 --i-am-authorized --out reports
contrascan-cli lab                      # safe self test on 127.0.0.1
```

Want to try it without scanning anything real? **Scan > Self-test** runs against synthetic services on your own PC.

## What you get

| | |
|---|---|
| **Threat tiers** | Every result is ranked by what attackers are doing: **HOT** (in use this week), **EXPLOITED** (on the CISA Known Exploited Vulnerabilities list), **PREV. EXPLOITED**, and **RISKY**. |
| **Fix plan** | `fix-plan.md` in every export: one entry per action with the hosts it applies to, most urgent first. Ready to paste into a ticket. |
| **Confirmed fixed** | Already patched a server that still shows as HOT? Open **Details**, choose **Confirm fixed on the host...** and say how you checked. The row moves to its own tab and your statement travels with every report. It lapses by itself when a new CVE is listed for the check or the service reports a different version. |
| **What changed** | Scan the same addresses again and ContraScan lists new services, new findings and what stopped answering. |
| **Local network scan** | **My local network** scans the private subnet your PC is on with a port list made for the inside: file sharing, remote desktop, printers, hypervisors, storage, databases and device admin pages. A replacement for the IP scanner you would otherwise go looking for. |
| **Inside or outside view** | A scan of your own address from behind it is not what the internet sees. ContraScan tells you which view you have, and lets you save a network to scan from elsewhere. |
| **Honest results** | Each result says what was observed, how confident the check is, and what it does not prove. Every report lists what was not covered. |
| **Version fingerprints** | Exchange build and support status, NetScaler firmware date, RouterOS release, exposed management consoles and more, from safe read-only requests. |
| **Edge routers** | Cisco IOS XE and IOS, MikroTik RouterOS, Arista EOS, Juniper Junos, Catalyst SD-WAN Manager, Ubiquiti and DrayTek: exposed management, BGP that answers strangers, and the router flaws on the CISA exploited list, each with fix steps. |
| **Daily definitions and fixes** | New threat definitions and mitigation steps arrive as two signed packs from UBX Cloud. No reinstall. |

Exports go to `Documents\ContraScan\` as a ZIP: `report.json`, two CSVs, `summary.txt`, `fix-plan.md`, and `changes.txt` when there is an earlier scan to compare with.

## Read this before you rely on a result

- **Patch level cannot be seen from the network.** "Potentially affected" means the conditions for an attack are exposed. Confirm on the host. A patched server keeps matching until what the scan sees changes: once you have checked it, mark the finding **Confirmed fixed** (Details). That is your statement, shown as such, and the report keeps what the scan saw next to it.
- **A scan from behind your own address is an inside view.** Routers answer their own public address differently from inside: admin or DNS ports can look open when the internet cannot reach them, and port forwards can look closed when it can. For the real picture, save the network (Advanced) and scan it from another connection, such as a phone hotspot.
- **A local network scan is a different question.** It shows what devices on your network expose to each other, not what the internet can reach. A PC whose own firewall drops every connection looks empty. The address your PC happens to be on is not automatically yours to scan: a hotel, a customer site or an employer's network needs permission like any other.
- **No reply is not closed.** A firewall that drops packets and a closed port look the same. The coverage section of every report says how much was not assessed.
- **Routers rarely show their release before login.** A router result is a precondition or a checklist unless the router states its release, as RouterOS does on WebFig, FTP and Telnet. Devices are named only by what they say about themselves. See [docs/INTEL.md](docs/INTEL.md).
- **Not covered yet:** UDP services (IPsec, SNMP, DNS), IPv6, name-based virtual hosts, anything that needs a login.

## Only scan what is yours

Scanning systems without permission is illegal in most places and against most providers' terms. ContraScan asks you to state that the addresses are yours for every scan, and records that statement in the report. It does not offer a provider-sized block as "your network", and a scan covers at most 65,536 addresses unless you raise the limit yourself on the command line.

## What leaves your PC

| When | Goes to | What |
|---|---|---|
| Detecting your public IP | ubxcloud.com and ipify.org (icanhazip.com as a tie breaker) | An empty request. They see your address, which is the point. UBX Cloud does not log it. |
| Finding your network block | rdap.org and RIPEstat | Your public IP address. |
| A scan | The addresses you chose | TCP connections and read-only requests. |
| Daily update check (desktop app) | ubxcloud.com | A small file request, then the two packs when they changed. Nothing about you or your scans. |

Both lookups can be unticked on the first screen. The command line never checks for updates unless you run `intel update` or turn it on. Reports and scan history stay on your PC.

## Threat intel

ContraScan runs on two signed data packs from UBX Cloud:

- **Definitions:** what is hot, exploited and risky, built daily from the CISA KEV catalog plus curated rules and fingerprints for flaws under active attack.
- **Mitigations:** what to do about each finding: the fix, the stopgap until you can patch, and what to check afterwards.

Both are bundled, so ContraScan works offline. The desktop app checks `https://ubxcloud.com/contrascan/feed/v1` once a day. A downloaded pack is used only if it is signed by a UBX Cloud key compiled into the app and newer than the one in use. A pack is data: it cannot add code or change what ContraScan is allowed to send. See [docs/INTEL.md](docs/INTEL.md).

## For MSPs and IT teams

Drop an `org-profile.json` next to the executable to add your own network presets, a standing authorized scope, and Freshservice or email ticketing for findings. See [docs/ORG_PROFILE.md](docs/ORG_PROFILE.md).

More CLI:

```
contrascan-cli wan                          # your public address and its registered block
contrascan-cli lan                          # the local network this PC is on (sends nothing)
contrascan-cli scan --my-range --i-am-authorized --baseline last\report.json --out reports
contrascan-cli diff old\report.json new\report.json
contrascan-cli fix-plan reports\<job>\report.json
contrascan-cli confirm add reports\<job>\report.json --target 198.51.100.10:443 --note "update installed, build checked"
contrascan-cli confirm list                 # what you marked fixed on the host
contrascan-cli scan -t 10.0.0.0/24 --json   # NDJSON events for your own tooling
contrascan-cli intel status                 # pack versions, feed, trusted keys
contrascan-cli intel update                 # fetch new definitions and mitigations now
```

Exit codes: 0 clean, 2 high or critical findings, 3 not authorized, 4 stopped, 1 error. A finding you confirmed fixed on the host does not count toward 2 while that confirmation applies (`scan --no-confirmations` ignores them).

## Build from source

Rust 1.80 or later.

```
cargo test --workspace
cargo build --release -p contrascan-cli -p contrascan-gui
```

Tests run against synthetic services on 127.0.0.1 and never touch the network.

## Need a hand?

UBX Cloud's response team can patch, rotate keys and scan again from outside to confirm the fix. [ubxcloud.com](https://ubxcloud.com) · support@ubxcares.com

## Credits

ContraScan is built and maintained by [UBX Cloud](https://ubxcloud.com).

### Contributors

- Steven Panovski
- Gagan Kaur
- Mohamed Ali

### Friends of UBX Cloud

With thanks to the people outside the company who helped along the way.

- Mike Blackston
- Hew Majzlik
- Mike Zayti

## License

ContraScan is **source available**: free to use, with the source published so you can see exactly what it does. It is not open source. You may run it, read it, build it and change it for your own use. You may not redistribute it or a modified version of it. Improvements are welcome as pull requests, so that there is one version everyone can trust: see [CONTRIBUTING.md](CONTRIBUTING.md).

Full terms: [LICENSE](LICENSE) (UBX ContraScan Source Available License 1.0). Other authors' components: [THIRD-PARTY-LICENSES.txt](THIRD-PARTY-LICENSES.txt). Names and artwork: [NOTICE](NOTICE). Security reports: [SECURITY.md](SECURITY.md).

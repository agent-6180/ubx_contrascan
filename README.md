# UBX ContraScan

**See what your network exposes, to the internet and on the inside, and which of it attackers are using right now.**

![ContraScan](contrascan.png)

ContraScan is a free exposure scanner for Windows from [UBX Cloud](https://ubxcloud.com). It checks the addresses you own, from your public IP to the local network your PC is on, tells you which open services match flaws under active attack this week, and gives you a short fix plan. It is read-only: it never sends exploit traffic and never changes a target.

## Download

Get `UBX-ContraScan-<version>-win-x64.zip` from [Releases](../../releases). There is no installer.

> **Get it only here or from [ubxcloud.com](https://ubxcloud.com/resources/tools/contrascan/).** Look-alike download sites for popular network scanners have been used to plant backdoors on IT staff's PCs.

1. Check the zip against the SHA-256 shown next to it on the release page:
   `Get-FileHash .\UBX-ContraScan-<version>-win-x64.zip -Algorithm SHA256`
2. The programs are not code signed yet. Right click the zip, choose **Properties**, tick **Unblock**, then unzip.
3. `SHA256SUMS.txt` in the zip lists the checksums of both programs.

## Quick start

**Desktop app:** run `ContraScan.exe`, choose **My public IP**, **My network block**, **My local network** or type addresses, tick *These addresses are mine, or I have written permission to scan them*, and press **Scan**. **Scan > Self-test** runs against synthetic services on your own PC.

**Command line:**

```
contrascan-cli scan --my-ip --i-am-authorized --out reports
contrascan-cli scan --my-lan --i-am-authorized --out reports
contrascan-cli scan -t 198.51.100.0/24 --i-am-authorized --out reports
contrascan-cli lab                          # safe self test on 127.0.0.1
contrascan-cli diff old\report.json new\report.json
contrascan-cli fix-plan reports\<job>\report.json
contrascan-cli intel update                 # fetch new definitions and fixes now
```

Exit codes: 0 clean, 2 high or critical findings, 3 not authorized, 4 stopped, 1 error.

## What you get

| | |
|---|---|
| **Threat tiers** | **HOT** (in use this week), **EXPLOITED** (on the CISA Known Exploited Vulnerabilities list), **PREV. EXPLOITED** and **RISKY**. |
| **Fix plan** | `fix-plan.md` in every export: one entry per action with the hosts it applies to, most urgent first. |
| **Confirmed fixed** | Mark a finding you checked on the host. Your statement travels with every report and lapses by itself when what the scan sees changes. |
| **What changed** | Scan the same addresses again to see new services, new findings and what stopped answering. |
| **Local network scan** | File sharing, remote desktop, printers, hypervisors, storage, databases and device admin pages on the subnet your PC is on. |
| **Edge devices** | Exchange, IIS, NetScaler, Fortinet, Palo Alto, Ivanti, SonicWall, Cisco IOS XE, Juniper Junos, Arista EOS, MikroTik RouterOS and more, each with fix steps. |
| **Daily updates** | New definitions and fix steps arrive as signed data packs. No reinstall. |

Exports go to `Documents\ContraScan\` as a ZIP with `report.json`, CSVs, `summary.txt` and `fix-plan.md`.

## Read this before you rely on a result

- **Patch level cannot be seen from the network.** "Potentially affected" means the conditions for an attack are exposed. Confirm on the host.
- **A scan from behind your own address is an inside view.** For what the internet sees, save the network and scan it from another connection, such as a phone hotspot.
- **No reply is not closed.** Every report lists what was not covered.
- **Routers rarely show their release before login.** Most router results are a precondition or a checklist.
- **Not covered yet:** UDP services, IPv6, name-based virtual hosts, anything that needs a login.

## Only scan what is yours

Scanning systems without permission is illegal in most places. ContraScan asks you to state that the addresses are yours for every scan and records that statement in the report.

## What leaves your PC

| When | Goes to | What |
|---|---|---|
| Detecting your public IP | ubxcloud.com and ipify.org | An empty request. |
| Finding your network block | rdap.org and RIPEstat | Your public IP address. |
| A scan | The addresses you chose | TCP connections and read-only requests. |
| Daily update check | ubxcloud.com | A small file request. Nothing about you or your scans. |

The lookups can be turned off on the first screen. A downloaded pack is used only if it is signed by a UBX Cloud key built into the app. Reports stay on your PC.

## Help and reports

- A wrong or missing detection: open an issue with the product, version, what ContraScan said and what it should have said. Remove your addresses first.
- A security problem in ContraScan: see [SECURITY.md](SECURITY.md).
- Help fixing what it found: [ubxcloud.com](https://ubxcloud.com) · support@ubxcares.com

## Credits

ContraScan is built and maintained by [UBX Cloud](https://ubxcloud.com).

### Contributors

- Steven Panovski
- Gagan Kaur
- Mohamed Ali

### Friends of UBX Cloud

- Mike Blackston
- Hew Majzlik
- Mike Zayti

## License

Free to use under the UBX ContraScan Source Available License 1.0: see [LICENSE](LICENSE). This repository publishes the releases only. The source code is available on request: hello@ubxcloud.com. Names and artwork: [NOTICE](NOTICE).

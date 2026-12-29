# UBX ContraScan

<p align="center"><img src="contrascan-team.png" alt="ContraScan by UBX Cloud, with the team that built it" width="640"></p>

**See what your network exposes, to the internet and on the inside, and which of it attackers are using right now.**

![ContraScan findings window: one line per host, how soon to fix, and the details beside the list. Demo lab results on example addresses.](contrascan.png)

ContraScan is a free exposure scanner for Windows from [UBX Cloud](https://ubxcloud.com). It checks the addresses you own, from your public IP to the local network your PC is on, tells you which open services match flaws under active attack this week, and gives you a short fix plan. It is read-only: it never sends exploit traffic and never changes a target.

## Download

Get `UBX-ContraScan-<version>-win-x64.zip` from [Releases](../../releases). There is no installer.

> **Get it only here or from [ubxcloud.com](https://ubxcloud.com/resources/tools/contrascan/).** Look-alike download sites for popular network scanners have been used to plant backdoors on IT staff's PCs.

1. Check the zip against the SHA-256 shown next to it on the release page:
   `Get-FileHash .\UBX-ContraScan-<version>-win-x64.zip -Algorithm SHA256`
2. The programs are not code signed yet. Right click the zip, choose **Properties**, tick **Unblock**, then unzip.
3. `SHA256SUMS.txt` in the zip lists the checksums of both programs.
4. Later versions install themselves: **Update** in the status bar, or `contrascan-cli update`.

## Quick start

**Desktop app:** run `ContraScan.exe`, choose **My public IP**, **My network block**, **My local network** or type addresses, tick *These addresses are mine, or I have written permission to scan them*, and press **Scan**. **Scan > Self-test** runs against synthetic services on your own PC. **Alt+A** switches between the modern and the classic Windows look.

**Command line:**

```
contrascan-cli scan --my-ip --i-am-authorized --out reports
contrascan-cli scan --my-lan --i-am-authorized --out reports
contrascan-cli scan -t 198.51.100.0/24 --i-am-authorized --out reports
contrascan-cli scan -t mail.example.com --udp --i-am-authorized --out reports
contrascan-cli watch --help                 # daily rescan with alerts
contrascan-cli lab                          # safe self test on 127.0.0.1
contrascan-cli diff old\report.json new\report.json
contrascan-cli fix-plan reports\<job>\report.json
contrascan-cli ticket reports\<job>\report.json --target 198.51.100.7:443
contrascan-cli checks reports\<job>\report.json   # compromise check script
contrascan-cli intel coverage               # what is checked, and what is not
contrascan-cli intel update                 # fetch new definitions and fixes now
contrascan-cli update                       # install a new ContraScan version, if there is one
```

Exit codes: 0 clean, 2 high or critical findings, 3 not authorized, 4 stopped, 1 error.

## What you get

| | |
|---|---|
| **Threat tiers** | **HOT** (in use this week), **EXPLOITED** (on the CISA Known Exploited Vulnerabilities list), **PREV. EXPLOITED** and **RISKY**. |
| **Fix plan** | `fix-plan.md` in every export: one entry per action with the hosts it applies to, most urgent first. |
| **Check for compromise** | Read-only commands to run on the system itself, with what a sign of compromise looks like, and a script that runs the Windows ones for you. |
| **Fixed or accepted** | Mark a finding you checked on the host, or accept a risk with a reason and a review date. Your statement travels with every report and lapses by itself when what the scan sees changes. |
| **Fix within** | 3 days, 14 days or next maintenance, by what is attacked now and what the internet can reach. The date CISA set stays in Details. |
| **Certain or possible** | A filled badge is something the scan proved. An outline is possible and needs a look at the patch level. |
| **Daily rescan with alerts** | Rescan your addresses every day and hear only about changes, by Teams or another webhook, syslog or email. |
| **Clean results expire** | A version is called clean only while its list of fixed versions is fresh. After 14 days, or when CISA lists a newer flaw, it reads "unknown". |
| **Type in the build** | For products that hide their build, such as NetScaler and vCenter, type what the device shows and get a verdict. |
| **Send to UBX** | Unsure about a result? Save it as an email draft with addresses and names removed, read it, and send it for a second look. |
| **What changed** | Scan the same addresses again to see new services, new findings and what stopped answering. |
| **Local network scan** | File sharing, remote desktop, printers, hypervisors, storage, databases and device admin pages on the subnet your PC is on. |
| **Edge devices** | Exchange, IIS, NetScaler, Fortinet, F5, Check Point, Palo Alto, Ivanti, SonicWall, Cisco IOS XE, Juniper Junos, Arista EOS, MikroTik RouterOS and more, each with fix steps. |
| **MSP tools** | HaloPSA, N-able N-central, Mitel MiCollab, Veeam and vCenter, by version where they show one. |
| **Industrial and remote access** | Modbus, S7, DNP3, EtherNet/IP, BACnet, OPC UA, Niagara Fox, VNC, RDP and TeamViewer ports from the CISA exposure list. Industrial ports are only connected to, never sent anything. |
| **Daily updates** | New definitions and fix steps arrive as signed data packs. No reinstall. |

Exports go to `Documents\ContraScan\` as a ZIP with `report.json`, CSVs, `summary.txt`, `fix-plan.md`, a printable `summary.html` and, when there is something to check, `check-compromise.ps1`.

## Read this before you rely on a result

- **Patch level cannot be seen from the network.** "Potentially affected" means the conditions for an attack are exposed. Confirm on the host.
- **A scan from behind your own address is an inside view.** For what the internet sees, save the network and scan it from another connection, such as a phone hotspot.
- **No reply is not closed.** Every report lists what was not covered.
- **Routers rarely show their release before login.** Most router results are a precondition or a checklist.
- **UDP is checked only in part:** VPN (IKE), SNMP version 3 and DNS. No reply on UDP proves nothing.
- **Web sites that answer only to a name** are found when you enter the host name.
- **Not covered yet:** IPv6, SNMP versions 1 and 2c, WordPress plugins, anything that needs a login. **Help > What is covered** has the full list.

## Only scan what is yours

Scanning systems without permission is illegal in most places. ContraScan asks you to state that the addresses are yours for every scan and records that statement in the report.

## What leaves your PC

| When | Goes to | What |
|---|---|---|
| Detecting your public IP | ubxcloud.com and ipify.org | An empty request. |
| Finding your network block | rdap.org and RIPEstat | Your public IP address. |
| A scan | The addresses you chose | TCP connections, read-only requests and, if ticked, one question each to VPN, SNMP and DNS over UDP. Industrial ports: the connection only. |
| Scanning a host name | Your own DNS server | The name you typed. |
| Alerts, if you set them up | The webhook, syslog or mail server you enter | The addresses, products and results that changed. |
| Send to UBX | Nothing, until you send the draft | ContraScan saves an email draft on your PC; you read it and send it yourself. |
| Daily update check | ubxcloud.com | A small file request. Nothing about you or your scans. |
| Program update check (at start, can be turned off) | ubxcloud.com, and GitHub when you install one | A small file request, then the release zip. A new version is installed only if UBX Cloud signed it. |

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

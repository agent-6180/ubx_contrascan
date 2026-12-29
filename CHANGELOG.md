# Changelog

## 0.8.0

- **Results first.** The scan settings fold away when a scan ends, each host
  gets one line with its worst result, and **Fix within** says how soon to act:
  3 days, 14 days or next maintenance. Search with Ctrl+F. On a wide window
  Details opens beside the list.
- **Certain and possible look different.** A filled badge is something the scan
  proved; an outline is possible and needs a look at the patch level. The fix
  plan and the printable summary say the same.
- **Daily rescan with alerts.** **Scan > Rescan daily and alert** or
  `contrascan-cli watch`. Alerts go to Teams or another webhook, syslog or
  email, and only when something changed: a new open port, a new result to fix
  soon, a fix that came undone, or a rescan that failed.
- **Clean results expire.** A version is called clean only while its list of
  fixed versions is fresh. After 14 days without a review, or when CISA lists a
  newer flaw for the product, the result reads "unknown" instead.
- **Type in the build.** NetScaler, vCenter, Veeam Service Provider Console,
  N-central and MiCollab rarely show their build. Type what the device shows in
  Details and ContraScan judges it, marked as your statement.
- **Host names.** Enter a name and ContraScan scans its address and asks the
  web server for that name, so sites that share one address are found. Names
  seen in certificates are offered, never scanned by themselves.
- **UDP checks** for VPN gateways (IKE), SNMP version 3 and DNS servers that
  answer everyone. No password or community string is ever tried.
- **More products by version:** HaloPSA, N-able N-central, Mitel MiCollab,
  Exchange Server SE and newer RouterOS releases. Also recognised: F5 BIG-IP,
  Check Point, GitLab, PaperCut, WordPress, Cisco Secure Email Gateway,
  FortiWeb and FortiManager. New: control consoles of AI attack tools such as
  ARTEX and AntiFox. Most of this is data in the signed packs, so 0.7.0 already
  has it.
- **What is covered** (Help menu) lists every check and what no scan can see.
- The default outside scan covers 87 ports and the local network scan 85.
- The printable summary can carry a customer's name and logo.

## 0.7.0

- **Check for signs of compromise.** Most findings now come with read-only
  commands to run on the system itself, and what a sign of compromise looks
  like in the output. Open **Details**, then **Check for compromise**. ContraScan
  never runs them.
- **Compromise check script.** **Tools > Create compromise check script**
  writes `check-compromise.ps1`, a `.cmd` launcher and a list of device
  commands for the open findings. The script only reads, and writes its
  results to a text file next to it.
- **Send to UBX.** For a result ContraScan could not settle (see the new
  **Unknown** tab), or any other, **Send to UBX** saves an unsent email draft
  with the details attached. Addresses, host and domain names, certificate
  names, cookies and tokens are replaced first, and you read and edit the
  draft before you send it yourself.
- **A modern Windows program in UBX Cloud navy, or a classic one.** A
  toolbar, keyboard shortcuts (F5 scan, F1 glossary, Enter details, Ctrl+T
  copy as ticket, Ctrl+R recheck) and Details as a property sheet. Press
  **Alt+A** (or View > Modern look) for the classic Windows look; ContraScan
  remembers your choice. The window opens large, can be resized, and the
  main screen is less busy. The status bar has an **Open folder** button.
- **Updates itself.** ContraScan looks for a new version at start (you can
  turn this off). **Update** in the status bar downloads it, checks that UBX
  Cloud signed it and that every file matches, and swaps it in; **Restart to
  update** finishes. Or run `contrascan-cli update`.
- **CISA deadline** column, overdue items in red.
- **Plain language:** what each result means, and a glossary.
- **Copy as ticket:** one finding as plain text for any helpdesk or email.
- **Accept a risk** with a reason and a review date. It comes back on that
  date, or sooner if the scan sees something new.
- **Printable summary:** `summary.html` in every export.
- **Recheck** one address and port without scanning everything again.
- **Industrial and remote access ports** from the CISA exposure list (Modbus,
  S7, DNP3, EtherNet/IP, BACnet, OPC UA, Niagara Fox, TeamViewer). On
  industrial ports ContraScan only opens and closes the connection and sends
  nothing. The default outside scan covers 83 ports.

## 0.6.2

- **Edge routers.** ContraScan now recognises Cisco IOS XE and IOS, MikroTik
  RouterOS, Arista EOS, Juniper Junos, Cisco Catalyst SD-WAN Manager, Ubiquiti
  and DrayTek, and carries fix steps for each. It flags MikroTrick
  (CVE-2026-67279) whenever RouterOS SSH answers, judges a RouterOS release when
  the router states one, and reports an exposed IOS XE Web UI, Smart Install
  port, Arista eAPI, Winbox or bandwidth test server, BGP that answers hosts
  that are not peers, and NETCONF. Most of this is data in the signed packs,
  so 0.6.0 and 0.6.1 get it from the update feed.
- The default outside scan covers 64 ports instead of 56: BGP, NETCONF, the
  MikroTik bandwidth test, Cisco Smart Install, TR-069, Winbox and the RouterOS
  API were added.
- The built in lab has five router fixtures, so the demo shows what a router
  finding looks like.

## 0.6.1

- **Confirmed fixed on the host.** Patch level cannot be seen from the network,
  so a server you already patched keeps matching. Open **Details** on the
  finding, choose **Confirm fixed on the host...** and say how you checked. The
  row moves to a **Confirmed fixed** tab and your statement (who, when, how)
  travels with every report, next to what the scan saw. It is never presented
  as a scan result.
- A confirmation lapses by itself when a new CVE is listed for the check, when
  the service reports a different version, or when the scan starts showing the
  flaw directly. The row goes back to its tier and the report says why.
- Only findings about a named CVE whose patch state the scan could not see can
  be confirmed. Verified findings and plain exposures cannot: fix those and
  scan again.
- CLI: `confirm add`, `confirm list`, `confirm remove`, and
  `scan --no-confirmations`. A confirmed finding does not count toward exit
  code 2 while the confirmation applies.
- Fixed: on a Windows PC in light mode the selected row was pale blue under
  white text and hard to read, and some spacing differed from the intended
  look.
- Report schema 1.2 (additive): `report.confirmations`.

## 0.6.0 (first public release)

- **Scan what is yours in two clicks.** ContraScan finds the public address of
  your connection and the network block it is registered in, and offers both.
  Tick one box to state the addresses are yours, then Scan.
- **Local network scan.** "My local network" scans the private subnet your PC
  is on, with a port list made for the inside: file sharing, remote desktop,
  printers, hypervisors, storage, databases and device admin pages. The report
  says plainly that this is a view from inside, not what the internet reaches.
- **Inside or outside view.** A scan of your own address from behind it is not
  what the internet sees, and the report says so. Save a network by name and
  scan it from another connection to get the real outside view.
- **Fix plan.** Every report now comes with `fix-plan.md`: one entry per action
  with the hosts it applies to, most urgent first.
- **What changed.** A repeat scan of the same addresses shows new services, new
  findings, and what no longer answers. `contrascan-cli diff` compares any two
  reports.
- **Threat tiers.** Results are ranked by what attackers are using now: hot,
  exploited (CISA KEV), previously exploited, and still risky.
- **Daily definitions and mitigations.** Two signed packs from
  `https://ubxcloud.com/contrascan/feed/v1`: what to look for, and how to
  fix it. A pack is used only if it is signed by UBX Cloud and newer than the
  one in use.
- CLI: `scan --my-ip`, `scan --my-range`, `--i-am-authorized`, `--baseline`,
  `wan`, `diff`, `fix-plan`, `intel update`, `intel feed`.

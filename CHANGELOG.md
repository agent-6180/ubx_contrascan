# Changelog

## 0.6.2

- **Edge routers.** ContraScan now recognises Cisco IOS XE and IOS, MikroTik
  RouterOS, Arista EOS, Juniper Junos, Cisco Catalyst SD-WAN Manager, Ubiquiti
  and DrayTek, and carries fix steps for each. It flags MikroTrick
  (CVE-2026-67279) whenever RouterOS SSH answers, judges a RouterOS release when
  the router states one, and reports an exposed IOS XE Web UI, Smart Install
  port, Arista eAPI, Winbox or bandwidth test server, BGP that answers hosts
  that are not peers, and NETCONF. Most of this is data in the signed packs,
  so 0.6.0 and 0.6.1 get it from the feed. See "Edge routers" in
  [docs/INTEL.md](docs/INTEL.md) for the limits.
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
- Fixed: *Other addresses* could be prefilled with addresses saved on the same
  PC by an organization edition. Each edition now only offers what it saved
  itself.
- The organization edition shows where its network presets come from, with the
  path of the profile file.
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
  one in use. See [docs/INTEL.md](docs/INTEL.md).
- **Org profiles.** An organization can add its own network presets and
  helpdesk defaults with one local file. See [docs/ORG_PROFILE.md](docs/ORG_PROFILE.md).
- CLI: `scan --my-ip`, `scan --my-range`, `--i-am-authorized`, `--baseline`,
  `wan`, `diff`, `fix-plan`, `intel update`, `intel feed`.

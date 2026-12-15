# Changelog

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

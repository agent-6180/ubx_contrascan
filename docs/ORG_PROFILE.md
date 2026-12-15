# Org profile

Out of the box ContraScan knows no networks and has no helpdesk integration.
An organization that runs it as an internal tool can add both with one local
file, `org-profile.json`. The file is yours: it is never downloaded and never
uploaded.

ContraScan looks for it in this order:

1. the path in the `CONTRASCAN_ORG_PROFILE` environment variable
2. `org-profile.json` next to the executable
3. `org-profile.json` in the config folder (`%APPDATA%\UBX\ContraScan\` on Windows)

An invalid profile is reported at startup and ignored. Remove the file to get
the public edition back.

## What it adds

- **Network presets.** Named lists of prefixes (usually one ASN each) offered
  as one-click targets, with a dated snapshot for offline use and a live
  refresh from RIPEstat.
- **Authorized scope.** With a profile, ranges are authorized once and kept in
  settings, instead of ticking the box for each scan.
- **Helpdesk tickets.** A *Create ticket* button on findings: Freshservice API
  first, then your SMTP relays in order, then Brevo. The profile carries the
  routing defaults (group, department, helpdesk address). API keys and SMTP
  passwords are never in the profile: they live in the OS credential store.
- **Address cap.** `max_addresses` per scan. The public edition allows 65,536.

A preset is a convenience, not an authorization. Preset ranges go through the
same engine check as typed targets.

## Example

See [org-profile.example.json](org-profile.example.json).

| Field | Meaning |
|---|---|
| `schema` | Must be `1` |
| `name` | Shown in the app |
| `presets[].label` | Name in the dropdown |
| `presets[].asn` | ASN for live refresh, or `0` for a plain list |
| `presets[].prefixes` | IPv4 addresses, CIDRs or ranges |
| `presets[].retrieved_at` | Date of the snapshot, shown to the operator |
| `ticketing` | Optional. Present means the ticket integration is offered |
| `max_addresses` | Optional per-scan cap |

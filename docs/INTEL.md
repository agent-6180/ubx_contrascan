# Threat intel: corpus, detection and updates

ContraScan answers one question first: **is anything here a target for what attackers are exploiting right now?** The intel pack is the corpus behind that answer. It's versioned data, signed by UBX, and updated without shipping a new binary.

## Tiers

| Tier | Source | Meaning |
|---|---|---|
| **HOT** | curated rules (`data/intel/curated.json`) | Being attacked now. Fix first. |
| **EXPLOITED** | CISA KEV, added within `hot_window_days` (default 180) | Known exploited, recently. |
| **PREV. EXPLOITED** | CISA KEV, older | Was exploited. Still risky if unpatched. |
| **RISKY** | curated rules | Not known exploited yet, but probed or easy to weaponize. Promoted to HOT automatically when its CVE lands on KEV. |

The tier is independent of `outcome`, `severity` and `confidence` (docs/DATA_CONTRACTS.md). A HOT tier with outcome *potentially affected* means the attack precondition is exposed. It does **not** mean the host is unpatched: patch level can't be seen from the network, and every intel result says so.

## How a rule decides

A rule lists `applies` conditions (all must match), then `branches` (first match wins), then a `default` verdict. Conditions only read what identification already collected: banner, HTTP headers, cookie names, Location, TLS ALPN, Alt-Svc, certificate, version. **Intel rules never send exploit or range traffic.**

Fields: `service product version port server location cookies alpn alt_svc cert banner http_status tls header:<name> any`. Ops: `contains not_contains equals present absent version_lt version_ge`. `a|b` means any of.

Example: IIS2Bleed (CVE-2026-145705) needs HTTP/2 or HTTP/3 on HTTP.sys:

```json
{ "applies": [ { "field": "server", "op": "contains", "value": "microsoft-iis|microsoft-httpapi" } ],
  "branches": [
    { "when": [ { "field": "alpn", "op": "equals", "value": "h2" } ], "outcome": "potentially_affected", "confidence": "medium", "note": "HTTP/2 negotiated…" },
    { "when": [ { "field": "alpn", "op": "equals", "value": "http/1.1" } ], "outcome": "not_applicable", "confidence": "medium", "note": "Server declined HTTP/2…" } ],
  "default": { "outcome": "inconclusive", "confidence": "low", "note": "…" } }
```

The ALPN value comes from one extra TLS handshake that offers `h2, http/1.1` and sends no application data.

**Families** map an identified product (IIS, Exchange, FortiOS, NetScaler, Ivanti, PAN-OS, SonicWall, Cisco ASA, VMware, Veeam, OpenSSH, RDP, SMB, Redis, Elasticsearch, and the edge routers: Cisco IOS / IOS XE / IOS XR, Junos, MikroTik RouterOS, Arista EOS, Catalyst SD-WAN, Ubiquiti, DrayTek…) to its KEV entries. That gives one *exposed service* result per endpoint: "N currently exploited, M previously exploited CVEs". It has low confidence and works as a prioritized checklist. CVEs already covered by a curated rule are excluded.

## Fingerprint probes (version detection as signed data)

Passive identification reads one `HEAD /`. Many products only reveal their version on a specific path, so the pack carries **probes**: one read-only request each, run on services they apply to, with the results stored as facts that rules and version labels read.

```json
{ "id": "exchange-ews", "applies": [ { "field": "any", "op": "contains", "value": "microsoft-iis|x-owa-version" } ],
  "method": "GET", "path": "/EWS/Exchange.asmx",
  "extract": [ { "from": "header:x-owa-version", "regex": "^(1[45]\\.\\d+\\.\\d+\\.\\d+)$", "fact": "fp_exchange_build", "set": "version" },
               { "from": "header:x-feserver", "fact": "fp_exchange_server" } ],
  "product": "Microsoft Exchange", "safety": "Unauthenticated GET; 401 carries the headers before any credential exchange." }
```

- `from`: `status`, `header:<name>`, `body` (first 64 KiB), `body_gzip_mtime` (build date in a gzip header, e.g. NetScaler `rdx_en.json.gz`).
- `set`: copy into the observation's `version` or `product`; `product` / `products[{fact, product}]` name the product when a fact was found.
- Rules read probe output as `fact:<name>`; notes can say `{version}`, `{product}`, `{fact:<name>}`.
- `version_labels` turn a version into a name and support status (`fact:version_label`, `fact:support_status`).

**Safety rails (enforced by the engine, not the pack):** GET/HEAD only, absolute path without control characters, no request body, no credentials, no NTLM/Negotiate, response read capped at 64 KiB, at most 6 probes per service, regexes size-limited, extracted values sanitized and length-capped, every probe must state why it is safe (`safety`). A pack that breaks a rule is refused at load.

Current probes: Exchange build and front-end server name (EWS 401), OWA sign-in and ECP reachability, NetScaler firmware build date and management-GUI exposure, page title and device markers for web services not yet named (J-Web, OpenVPN AS, the Cisco IOS XE Web UI, RouterOS WebFig with its release, EdgeOS, UniFi OS, SD-WAN Manager), the Arista eAPI realm, OpenVPN AS admin reachability.

## Edge routers

From 0.6.2 the default outside port list also covers what routers answer on: BGP (179), NETCONF over SSH (830), the MikroTik bandwidth test (2000), Cisco Smart Install (4786), TR-069 (7547), Winbox (8291) and the RouterOS API (8728, 8729). Versions 0.6.0 and 0.6.1 get the router definitions and fix steps from the feed and recognise what answers on the ports they already scan (RouterOS SSH and WebFig, the IOS XE Web UI, Arista eAPI). They do not scan the added ports unless asked to, read a BGP reply as Telnet, and can show a web proxy's version next to a product a probe named; the RouterOS release rule therefore judges a web service only when the WebFig page itself states the release.

| Platform | Recognised by | What the definitions say |
|---|---|---|
| Cisco IOS XE (ASR 1000 and others) | the Web UI root page, a one line script that redirects to `/webui` (matched only at the start of the body) | Web UI reachable: the CVE-2023-20198 precondition, release not visible |
| Cisco IOS | `Server: cisco-IOS`, SSH banner `Cisco-1.25` | HTTP server reachable; KEV checklist |
| Cisco Smart Install | TCP 4786 open (port only) | CVE-2018-0171 precondition |
| MikroTik RouterOS | SSH banner `ROSSSH`, the WebFig page title and the release it prints, FTP and Telnet greetings, the bandwidth test greeting on 2000 | MikroTrick (CVE-2026-67279 with CVE-2026-86060) when SSH answers; a verdict by release when the router states one; WebFig, Winbox, API and bandwidth test exposure |
| Arista EOS | the eAPI realm `COMMAND_API_AUTH` on `/command-api` | eAPI reachable; KEV checklist (CVE-2026-7473 has no fix planned) |
| Juniper Junos (SRX, EX, MX) | the J-Web login page | J-Web reachable; KEV checklist with the CVE-2025-21590 fixed releases |
| Cisco Catalyst SD-WAN Manager | the exact login page title | login reachable; KEV checklist |
| Ubiquiti EdgeOS / UniFi OS, DrayTek Vigor | the exact login page title, or the certificate the device presents | KEV checklist |
| Any router | a BGP message sent to a host that is not a peer; an SSH server on port 830 | BGP answers strangers; NETCONF reachable |

Limits, stated in every result they apply to:

- **A device is named only by what it says about itself**: its own page, banner, realm or certificate. A page that merely mentions a product is not matched, and consumer brands (Zyxel, TP-Link, D-Link, NETGEAR) are not named yet for that reason.
- **Routers rarely show their release before login.** RouterOS is the exception when WebFig, FTP or Telnet is open. Everything else is a precondition or a checklist, never a statement that the router is unpatched.
- **UDP is not scanned.** SNMP (CVE-2025-20352 and the older IOS SNMP entries), IKE and DNS on a router are out of reach of this scan. The Cisco checklist says so.
- **A Junos router that only answers SSH looks like any OpenSSH host.** It is not named.
- **Winbox, the RouterOS API and Smart Install are port numbers only**: those protocols wait for the client to speak, and ContraScan sends nothing.
- These fingerprints were built from vendor and researcher documentation and checked against fixtures, not against real devices.

## Adding this week's zero-day

1. Add a rule to `data/intel/curated.json`: tier `hot` or `risky`, network-observable conditions, honest `limitations`, `remediation`, references.
2. Push to `main`. The `intel` workflow rebuilds the pack with the latest KEV, signs it, commits `data/intel/pack.json` and publishes it to the feed.
3. Installed copies pick it up on their next update check. New builds bundle it.

If the CVE later appears on KEV, the next build fills in `kev_date_added`, sets `exploited_in_wild` and promotes a `risky` rule to `hot`.

## Updates

ContraScan uses two packs, each signed on its own:

| Pack | Feed file | What it carries |
|---|---|---|
| Definitions | `definitions.json` | Rules, fingerprint probes, version labels, the CISA KEV entries, the call to action |
| Mitigations | `mitigations.json` | For each check: the fix, the stopgap, the aftercare and how to confirm, as text |

- **Bundled.** Both are compiled into the binary, so ContraScan always works offline.
- **Feed.** `https://ubxcloud.com/contrascan/feed/v1/` serves `manifest.json`, the two packs and a `.sig` file for each. The manifest lists each pack's sequence and SHA-256, so an unchanged feed costs one small request.
- **Trust.** A downloaded pack is used only if its Ed25519 signature verifies against a key in `data/intel/trusted-keys.txt` (compiled in) or a key you added yourself, **and** its `sequence` is higher than the pack in use, so an old pack can never replace a newer one. The cached copy is verified again on every start. Anything that fails is ignored and the bundled pack is used. The manifest is only a hint: it is never trusted in place of a signature.
- **You decide when.** The desktop app asks on the first screen and then checks once a day. Settings has `manual`, `on launch` and `daily`. The command line only checks when you run `contrascan-cli intel update`, unless you set `contrascan-cli intel config --policy daily`.
- **What is sent.** Plain GET requests for those files. Nothing about you or your scans.

A pack is data. Definitions can add rules, fingerprint probes (GET and HEAD only, validated before use) and text. Mitigations are text, length capped, shown as is. Neither can add code or change what ContraScan is allowed to send.

### How the UBX Cloud feed is produced

1. A workflow in this repository rebuilds both packs every day from the CISA KEV catalog and the curated files (`data/intel/curated.json`, `data/intel/mitigations.curated.json`) and puts them, unsigned, on the `feed-src` branch.
2. UBX Cloud's publisher fetches them, checks them (schema, size, read-only probes, no rollback), signs them and serves them. The signing key never leaves UBX Cloud and is not in this repository or its CI.

Clients never read `feed-src`: an unsigned pack is ignored.

### Running your own feed

A fork or an internal team can publish its own packs:

```
contrascan-cli intel keygen --key-id my-intel-2026 --out-dir <offline folder>
contrascan-cli intel build --kev kev.json
contrascan-cli intel sign data/intel/pack.json --key <secret file> --key-id my-intel-2026
contrascan-cli intel sign data/intel/mitigations.json --key <secret file> --key-id my-intel-2026
contrascan-cli intel feed --out feed/v1
```

Host the `feed/v1` folder on any static HTTPS location. Give users the public line (`my-intel-2026 <base64>`) and the URL:

```
contrascan-cli intel config --feed https://intel.example.org/feed/v1 --add-key "my-intel-2026 <base64>"
```

The signature is a plain Ed25519 signature over the exact file bytes, so `openssl pkeyutl -sign -rawin` produces a valid one too.

## Call to action

`cta` in `curated.json` (headline, body, button, URL, email) is shown in the app and at the end of every report. It ships with the definitions pack.

## CLI

```
contrascan-cli intel status
contrascan-cli intel show [--tier hot|risky|exploited|previously-exploited] [--json]
contrascan-cli intel update [--feed URL]
contrascan-cli intel config --feed URL --policy manual|on-launch|daily [--add-key "id base64"]
contrascan-cli intel build | keygen | sign | verify | feed     # publisher tools
```

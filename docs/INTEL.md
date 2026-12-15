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

**Families** map an identified product (IIS, Exchange, FortiOS, NetScaler, Ivanti, PAN-OS, SonicWall, Cisco ASA, VMware, Veeam, OpenSSH, RDP, SMB, Redis, Elasticsearch…) to its KEV entries. That gives one *exposed service* result per endpoint: "N currently exploited, M previously exploited CVEs". It has low confidence and works as a prioritized checklist. CVEs already covered by a curated rule are excluded.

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

Current probes: Exchange build and front-end server name (EWS 401), OWA sign-in and ECP reachability, NetScaler firmware build date and management-GUI exposure, page title for unidentified web services (names J-Web and OpenVPN AS), OpenVPN AS admin reachability.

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

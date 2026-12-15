# Security policy

## Reporting a vulnerability in ContraScan

Email **support@ubxcares.com** with the subject `ContraScan security`. Please
include the version (`contrascan-cli --version`), what you observed and how to
reproduce it. Do not open a public issue for a vulnerability.

You will get an acknowledgement within 3 business days. We will tell you what we
found, when a fix will ship, and we will credit you in the changelog unless you
ask us not to.

In scope: the scanner, the desktop app, intel pack parsing and signature
verification, report and export handling. A malicious target must never be able
to run code on, or exfiltrate data from, the machine running the scan.

## What ContraScan will and will not do

- It opens TCP connections and sends read-only requests (GET, HEAD, a TLS
  handshake, a Redis PING). It never sends exploit traffic, credentials or
  payloads, and never changes a target.
- It scans only what the operator states they are authorized to scan. That
  statement is recorded in every report.
- Everything a target sends back (banners, headers, certificates, bodies) is
  treated as untrusted: length capped, control characters stripped, never
  rendered as markup.
- Intel packs are data, never code. A downloaded pack is used only if it is
  signed by a trusted Ed25519 key and newer than the active one.

## Responsible use

Scanning systems without permission is illegal in most places and against most
providers' terms. ContraScan is for checking your own exposure, or a client's
with their written permission.

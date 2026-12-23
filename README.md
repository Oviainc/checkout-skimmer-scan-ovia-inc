# Checkout Skimmer Scan, an OVIA original

Scan checkout page files for WebRTC payment skimmer code and card theft indicators, built from the Black Friday 2026 skimmer case.

Sample output, on the bundled poisoned samples (trimmed):

```text
Checkout skimmer scan -- case: InfoHawk, Nov 27, 2026
Files scanned: 2
  - samples/poisoned-checkout.html
  - samples/poisoned-skimmer.js

Findings: 22
[CRITICAL] known-indicators -- samples/poisoned-checkout.html
  Published indicator string present: KghRtc (InfoHawk, Nov 27, 2026).
  Evidence: line 37: var channelLabel = "KghRtc";
[CRITICAL] webrtc-exfiltration-shape -- samples/poisoned-skimmer.js
  RTCPeerConnection with createDataChannel in a checkout script. A WebRTC data channel moves data outside HTTP monitoring and outside CSP connect-src -- the exfiltration channel of the published case.
  Evidence: line 22: var channel = pc.createDataChannel("KghRtc");

VERDICT: INDICATORS FOUND
```

Run it: `python3 skimmer_scan.py samples/poisoned-checkout.html samples/poisoned-skimmer.js`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the checkout skimmer scan, built by OVIA: a local, offline, defensive detection checker for the checkout skimmer published by InfoHawk on November 27, 2026. The store operator runs it over saved checkout page HTML and local script files, and it reports the indicator strings and code shapes of the published case. Detection side only, on the operator's own files.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

The Black Friday 2026 skimmer hid in the one page a store can least afford to lose, exfiltrating over WebRTC where page watchers rarely look. The case facts were verified in full against the InfoHawk report before a single pattern was encoded, and the checker was built for the operator's side of the counter: local files, static analysis, no fetching of live pages.

# Checkout Skimmer Scan — the Black Friday 2026 WebRTC Skimmer Case

A local, offline, defensive detection checker for the checkout
skimmer published by InfoHawk on November 27, 2026. The checker
runs static pattern analysis over files the store operator
supplies — saved checkout page HTML and local script files, or a
directory of them — and reports the indicator strings and code
shapes of the published case. Python 3, standard library only.

**Local-only by design.** Cyber tools run on the operator's own
estate, and the checker makes no network calls of any kind: no
fetching of live pages, no probing, no external processes.
Detection side only, run by the store operator on the operator's
own files. Nothing supplied to the checker leaves the machine.

## The case

Source: InfoHawk report, November 27, 2026 — the sole primary
source for the case facts encoded in the checker, verified in
full before encoding:
https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

- A card skimmer was planted the week before Black Friday 2026
  on the checkouts of **Lascana, Samsonite, American Tourister,
  Revolve and FWRD**, and removed November 24–25, 2026 after
  notification.
- The skimmer harvested card number, expiry and CVV, plus name,
  address, phone and email, **as typed, before payment
  validation**.
- Of seven reconstructed steps, only one was an ordinary web
  request — a relay setup call to a northbridgeads host. The
  skimmer code arrived in **SHA-256-checked chunks assembled
  with eval**, and card data left over a **WebRTC data channel
  relayed through Cloudflare TURN**, placing exfiltration
  outside CSP `connect-src` and most monitoring.
- Targeting covered **mobile and touch-screen checkout pages
  only**, so desktop scans missed the skimmer.
- Three delivery routes: an altered third-party marketing
  pixel; a cookie-consent banner configuration carrying a hidden
  image whose `onerror` handler loaded the script; and a
  tampered file on the retailer's own CDN.
- Published indicators: an S3 bucket pattern serving files
  named **Insds.js** and **gtage.js**; northbridgeads hosts with
  paths `/_cf/ice` and `/_cf/rel`; the strings **KghRtc**,
  **rtc-signal-v1** and **quickfetch**.
- Preventive control named by the source: a **strict CSP
  connect-src on payment pages** blocks the two setup requests
  of the chain.

**Source limits, carried in full:** live exfiltration was
captured on **one of the five sites only**, and whether real
shopper data was taken is **unknown**. No output from the
checker claims otherwise, and no output upgrades the case facts
beyond the source.

## Checks

Every finding carries a pattern class, a severity, and an
evidence snippet (line number plus the source line, trimmed).

1. **Known indicators (critical).** The published strings,
   hosts, paths and file names: `KghRtc`, `rtc-signal-v1`,
   `quickfetch`, `northbridgeads`, `/_cf/ice`, `/_cf/rel`,
   `Insds.js`, `gtage.js`, matched case-insensitively anywhere
   in a supplied file. A script or resource URL on an S3 bucket
   pattern without a skimmer file name rates **high** — the
   case served skimmer files from such a pattern, and an
   S3-hosted script on a checkout page needs a named owner.
2. **WebRTC exfiltration shape (critical / high).**
   `RTCPeerConnection` plus `createDataChannel` in a checkout
   script rates **critical**; a peer connection alone rates
   **high**. A TURN relay configured in `iceServers` rates
   **high**. A data-channel `send` combined with payment-field
   references in the same script rates **critical** — the
   complete exfiltration shape of the case.
3. **Card-field harvesting shape (high).** Payment-field
   references (at least two of card number / expiry / CVV) or
   form-wide input capture, combined with any outbound channel
   in the same script (fetch, XMLHttpRequest, sendBeacon, image
   beacon, WebSocket, WebRTC data channel), rates **high**.
   Field references plus form-wide capture with no outbound
   channel in the supplied files rates **medium** — the capture
   half of the shape, with the outbound half possibly in a file
   not supplied.
4. **Code delivery shape (high).** `eval` or the `Function`
   constructor over string-held code; a SHA-256 digest
   (`subtle.digest`) in a script that also assembles code —
   integrity-checked chunk assembly, the delivery shape of the
   case; and script elements created and inserted from code,
   which load whatever the remote end serves at run time.
5. **Delivery-route shape (medium / high).** An image tag with
   an `onerror` handler rates **high**, hidden or visible — the
   consent-banner route of the case. Every external script src
   on a supplied page is inventoried in the report; each remote
   (third-party) src also rates **medium**, because the case
   rode legitimate third parties and every remote script on a
   payment page runs with full access to the form. The third
   route, a tampered file on the store's own CDN, is covered by
   supplying the CDN file itself as an input: the shape checks
   judge first-party file content with no clean pass for a
   first-party path, and the report prints the route note with
   every run.
6. **CSP posture (medium).** The checker parses a CSP from a
   meta tag in a supplied page, or from a `--csp` string for
   pages whose policy arrives as an HTTP header. No CSP at all
   on a checkout page rates **medium**; a CSP with no
   `connect-src` rates **medium**; a wildcard `connect-src`
   rates **medium**. A present, exact `connect-src` earns no
   finding — the posture the source names as the preventive
   control.

## Usage

```bash
python3 skimmer_scan.py checkout.html
python3 skimmer_scan.py checkout.html checkout.js vendor.js
python3 skimmer_scan.py ./saved-checkout-files/
python3 skimmer_scan.py checkout.html --csp "default-src 'self'; connect-src 'self'"
python3 skimmer_scan.py ./saved-checkout-files/ --json
```

Arguments: one or more files or directories (directories are
walked for `.html`, `.htm`, `.js`, `.mjs` and `.txt` files),
`--csp` (a CSP header or meta value to judge), `--json`
(machine-readable output).

Sample run against the poisoned samples:

```bash
python3 skimmer_scan.py samples/poisoned-checkout.html samples/poisoned-skimmer.js
# VERDICT: INDICATORS FOUND, exit code 1
python3 skimmer_scan.py samples/clean-checkout.html
# VERDICT: NO PATTERNS FOUND ON SUPPLIED FILES, exit code 0
```

Exit codes: `1` on INDICATORS FOUND, `0` otherwise (including
SUSPICIOUS PATTERNS), `2` on a usage or input error.

## Verdicts

- **INDICATORS FOUND** — at least one critical finding: a
  published indicator string, or the complete WebRTC
  exfiltration shape. Treat the page as compromised until the
  matching code is accounted for: pull the page and every
  script in the inventory from the payment flow, preserve the
  supplied files and server-side originals for investigation,
  and rotate anything the page could have touched.
- **SUSPICIOUS PATTERNS** — high or medium findings only:
  shapes that match skimmer behaviour without a published
  indicator. Each finding names the shape and the evidence;
  every flagged script needs a named owner and a written
  business reason, or removal from the checkout page.
- **NO PATTERNS FOUND ON SUPPLIED FILES** — no encoded pattern
  matched, with the standing caveat printed on every report:
  a static scan of supplied files only. A tampered CDN file, a
  tag-manager change after capture, or code delivered only to
  mobile and touch sessions may not appear in the supplied
  files. A clean verdict is never a promise that a checkout is
  free of skimmers.

## Limits

- **Supplied files only.** The checker never fetches a live
  page. A verdict covers exactly the files supplied, in the
  state captured. Save checkout pages and scripts from the
  mobile and touch rendering as well as desktop — the case
  targeted mobile and touch only, and a desktop capture would
  have missed the skimmer code entirely.
- **Static patterns, not behaviour.** The checker reads code
  shape, not run-time behaviour. Obfuscation beyond the encoded
  shapes, server-side skimming, and compromise of the payment
  processor sit outside the reach of the checks.
- **Indicators are case-bound.** The critical strings come from
  one published case. A different skimmer family with different
  strings earns findings only through the generic shapes
  (checks 2 to 5), at high or medium severity.
- **The S3 pattern is a prompt, not a verdict.** Legitimate
  stores host assets on S3. The high finding asks for a named
  owner and a business reason; the critical findings start at
  the published file names and strings.
- **CSP judged as supplied.** A policy delivered as an HTTP
  header never appears in saved page files; supply the header
  value with `--csp`. A strict `connect-src` blocks the setup
  requests of the published chain per the source — the data
  channel itself rides WebRTC, so CSP is one layer, not the
  whole defence.
- **Source limits stand.** Live exfiltration was captured on
  one of the five case sites only, and whether real shopper
  data was taken is unknown. Findings describe code found in
  supplied files, never shopper harm.

## Tests

Offline unit tests cover every check class (indicators
including each published string and the S3 pattern, WebRTC
shapes, harvesting combinations, code-delivery shapes,
delivery routes, CSP parsing and posture), the external-script
inventory, the sample files end to end, verdicts and CLI exit
codes, JSON output parseability, and a guard test confirming
no network or process-spawning module appears in the checker
source:

```bash
python3 -m unittest test_skimmer_scan -v
```

53 tests, all passing at delivery.

## Sources

- InfoHawk — Black Friday WebRTC skimmer report, Nov 27, 2026: https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.

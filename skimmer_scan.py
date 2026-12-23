#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""
Checkout skimmer detection checker -- the Black Friday 2026
WebRTC skimmer case (InfoHawk report, Nov 27, 2026).

Static pattern analysis over files the store operator supplies:
saved checkout page HTML and local script files, or a directory
of such files. The checker looks for the shapes of the published
case and of checkout skimming generally:

  - the published indicator strings, hosts, paths and file names
  - WebRTC data-channel exfiltration shapes
  - card-field harvesting shapes
  - chunked, integrity-checked, eval-assembled code delivery
  - the three delivery routes the case used (altered third-party
    pixel, cookie-consent banner hidden image with an onerror
    script loader, tampered file on the store CDN)
  - CSP posture on the checkout page, per the preventive control
    the source names: a strict CSP connect-src on payment pages
    blocks the two setup requests of the published chain

Case facts encoded (InfoHawk, Nov 27, 2026; sole primary source):
a card skimmer planted the week before Black Friday 2026 on the
Lascana, Samsonite, American Tourister, Revolve and FWRD
checkouts, removed Nov 24-25, 2026 after notification. The
skimmer harvested card number, expiry and CVV plus name, address,
phone and email as typed, before payment validation. Of seven
reconstructed steps only one was an ordinary web request -- a
relay setup call to a northbridgeads host; the skimmer code
arrived in SHA-256-checked chunks assembled with eval, and card
data left over a WebRTC data channel relayed through Cloudflare
TURN, outside CSP connect-src and most monitoring. Targeting
covered mobile and touch-screen checkout pages only, so desktop
scans missed the skimmer. Source limits: live exfiltration was
captured on one of the five sites only, and whether real shopper
data was taken is unknown.

Local-only by design (standing rule, Nov 27, 2026): detection
side only, run by the store operator on the operator's own files.
The checker makes NO network calls of any kind, fetches no live
page, and spawns no external process. Verdicts come only from
supplied files and an optional operator-supplied CSP string.

Standard library only. Runs fully offline.
"""

import argparse
import json
import os
import re
import sys

CASE_SOURCE = "InfoHawk, Nov 27, 2026"
CASE_URL = "https://www.infohawk.com/news/2026-11-27-black-friday-webrtc-skimmer"

VERDICT_INDICATORS = "INDICATORS FOUND"
VERDICT_SUSPICIOUS = "SUSPICIOUS PATTERNS"
VERDICT_CLEAN = "NO PATTERNS FOUND ON SUPPLIED FILES"

CAVEAT = (
    "Standing caveat: a static scan of supplied files only. A "
    "tampered file served from the store CDN, a tag-manager "
    "change made after the page capture, or code delivered only "
    "to mobile and touch sessions may not appear in the supplied "
    "files. A clean verdict means no encoded pattern was found "
    "in the files supplied -- never a promise that a checkout "
    "is free of skimmers."
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}

CHECK_INDICATORS = "known-indicators"
CHECK_WEBRTC = "webrtc-exfiltration-shape"
CHECK_HARVEST = "card-field-harvesting-shape"
CHECK_CODE_DELIVERY = "code-delivery-shape"
CHECK_ROUTE = "delivery-route-shape"
CHECK_CSP = "csp-posture"

# ---------------------------------------------------------------------------
# Published indicators (InfoHawk, Nov 27, 2026)
# ---------------------------------------------------------------------------

INDICATOR_STRINGS = (
    "KghRtc",
    "rtc-signal-v1",
    "quickfetch",
    "northbridgeads",
    "/_cf/ice",
    "/_cf/rel",
    "Insds.js",
    "gtage.js",
)

S3_SCRIPT_RE = re.compile(
    r"(?:[a-z0-9][a-z0-9.\-]*\.)?s3(?:[.\-][a-z0-9\-]+)?"
    r"\.amazonaws\.com/[^\s\"'<>]+",
    re.IGNORECASE,
)

SKIMMER_FILE_NAMES = ("insds.js", "gtage.js")

# ---------------------------------------------------------------------------
# Shape patterns
# ---------------------------------------------------------------------------

RTC_RE = re.compile(r"\b(?:webkit|moz)?RTCPeerConnection\b")
DATA_CHANNEL_RE = re.compile(r"\.createDataChannel\s*\(")
ICE_SERVERS_RE = re.compile(r"iceServers", re.IGNORECASE)
TURN_URL_RE = re.compile(r"\bturns?\s*:\s*[^\s\"',\]]+")
CHANNEL_SEND_RE = re.compile(r"\.send\s*\(")

EVAL_RE = re.compile(r"(?<![\w.])eval\s*\(")
FUNCTION_CTOR_RE = re.compile(r"\bnew\s+Function\s*\(")
DIGEST_RE = re.compile(r"(?:crypto\s*\.\s*)?subtle\s*\.\s*digest\s*\(")
CREATE_SCRIPT_RE = re.compile(
    r"createElement\s*\(\s*[\"']script[\"']\s*\)", re.IGNORECASE
)
SCRIPT_SRC_ASSIGN_RE = re.compile(r"\.src\s*=")
APPEND_RE = re.compile(r"\.(?:appendChild|append|insertBefore)\s*\(")

FIELD_CATEGORY_RES = {
    "card number": re.compile(
        r"card[\-_ ]?number|cc[\-_ ]?num(?:ber)?|cardnumber|"
        r"\bpan\b|primary[\-_ ]?account",
        re.IGNORECASE,
    ),
    "expiry": re.compile(
        r"cc[\-_ ]?exp|exp[\-_ ]?date|expiry|expiration",
        re.IGNORECASE,
    ),
    "cvv": re.compile(
        r"\bcvv\b|\bcvc\b|card[\-_ ]?code|security[\-_ ]?code",
        re.IGNORECASE,
    ),
}
FIELD_READ_RE = re.compile(
    r"(?:querySelector(?:All)?|getElementById|getElementsByName)"
    r"\s*\([^)]{0,120}\)\s*(?:\.\s*value)?",
    re.IGNORECASE,
)
BROAD_CAPTURE_RES = (
    re.compile(
        r"querySelectorAll\s*\(\s*[\"'][^\"']*input", re.IGNORECASE
    ),
    re.compile(r"getElementsByTagName\s*\(\s*[\"']input[\"']", re.IGNORECASE),
    re.compile(r"\.forms\s*\[[^\]]+\]\s*\.\s*elements", re.IGNORECASE),
    re.compile(
        r"addEventListener\s*\(\s*[\"'](?:input|change|keyup|keydown)"
        r"[\"']",
        re.IGNORECASE,
    ),
)
OUTBOUND_RES = {
    "fetch": re.compile(r"(?<![\w.])fetch\s*\("),
    "XMLHttpRequest": re.compile(r"\bXMLHttpRequest\b"),
    "sendBeacon": re.compile(r"\bsendBeacon\s*\("),
    "image beacon": re.compile(r"\bnew\s+Image\s*\("),
    "WebSocket": re.compile(r"\bnew\s+WebSocket\s*\("),
    "WebRTC data channel": DATA_CHANNEL_RE,
}

SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE
)
INLINE_SCRIPT_RE = re.compile(
    r"<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL,
)
IMG_TAG_RE = re.compile(r"<img\b[^>]*>", re.IGNORECASE)
REMOTE_SRC_RE = re.compile(r"^(?:https?:)?//", re.IGNORECASE)
CSP_META_RE = re.compile(
    r"<meta\b[^>]*http-equiv\s*=\s*[\"']content-security-policy[\"']"
    r"[^>]*>",
    re.IGNORECASE,
)
CONTENT_ATTR_RE = re.compile(
    r"content\s*=\s*(?:\"([^\"]*)\"|'([^']*)')", re.IGNORECASE
)

TEXT_EXTENSIONS = (".html", ".htm", ".js", ".mjs", ".txt")
HTML_EXTENSIONS = (".html", ".htm")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def evidence_snippet(text, start, limit=120):
    """Return the trimmed source line around a match offset."""
    line_start = text.rfind("\n", 0, start) + 1
    line_end = text.find("\n", start)
    if line_end == -1:
        line_end = len(text)
    line = text[line_start:line_end].strip()
    if len(line) > limit:
        line = line[:limit - 3] + "..."
    line_no = text.count("\n", 0, start) + 1
    return "line %d: %s" % (line_no, line)


def make_finding(file_name, check, severity, detail, evidence):
    return {
        "file": file_name,
        "check": check,
        "severity": severity,
        "detail": detail,
        "evidence": evidence,
    }


def field_categories(text):
    """Return the set of payment-field categories named in text."""
    found = set()
    for category, pattern in FIELD_CATEGORY_RES.items():
        if pattern.search(text):
            found.add(category)
    return found


def outbound_channels(text):
    """Return the outbound channel names present in text."""
    return [
        name for name, pattern in OUTBOUND_RES.items()
        if pattern.search(text)
    ]


def has_broad_capture(text):
    return any(pattern.search(text) for pattern in BROAD_CAPTURE_RES)


# ---------------------------------------------------------------------------
# Check 1 -- known indicators
# ---------------------------------------------------------------------------

def check_indicators(file_name, text):
    findings = []
    lowered = text.lower()
    for literal in INDICATOR_STRINGS:
        index = lowered.find(literal.lower())
        if index != -1:
            findings.append(make_finding(
                file_name, CHECK_INDICATORS, "critical",
                "Published indicator string present: " + literal
                + " (" + CASE_SOURCE + ").",
                evidence_snippet(text, index),
            ))
    for match in S3_SCRIPT_RE.finditer(text):
        matched = match.group(0)
        if any(name in matched.lower() for name in SKIMMER_FILE_NAMES):
            continue  # the file-name literal finding already covers the hit
        findings.append(make_finding(
            file_name, CHECK_INDICATORS, "high",
            "Script or resource URL on an S3 bucket pattern. The "
            "published case served skimmer files (Insds.js / "
            "gtage.js) from an S3 bucket pattern; an S3-hosted "
            "script on a checkout page needs a named owner and a "
            "business reason.",
            evidence_snippet(text, match.start()),
        ))
    return findings


# ---------------------------------------------------------------------------
# Checks 2 to 4 -- script shapes (run over script text)
# ---------------------------------------------------------------------------

def check_webrtc(file_name, text):
    findings = []
    rtc = RTC_RE.search(text)
    if not rtc:
        return findings
    channel = DATA_CHANNEL_RE.search(text)
    categories = field_categories(text)
    send = CHANNEL_SEND_RE.search(text)
    if channel:
        findings.append(make_finding(
            file_name, CHECK_WEBRTC, "critical",
            "RTCPeerConnection with createDataChannel in a "
            "checkout script. A WebRTC data channel moves data "
            "outside HTTP monitoring and outside CSP connect-src "
            "-- the exfiltration channel of the published case.",
            evidence_snippet(text, channel.start()),
        ))
    else:
        findings.append(make_finding(
            file_name, CHECK_WEBRTC, "high",
            "RTCPeerConnection present in a checkout script with "
            "no data channel found in the supplied text. WebRTC "
            "has few legitimate uses on a payment page; the "
            "presence needs a named owner and a business reason.",
            evidence_snippet(text, rtc.start()),
        ))
    if ICE_SERVERS_RE.search(text) and TURN_URL_RE.search(text):
        match = TURN_URL_RE.search(text)
        findings.append(make_finding(
            file_name, CHECK_WEBRTC, "high",
            "TURN relay configured in iceServers. A third-party "
            "TURN relay is the relay leg of the published chain "
            "(card data relayed through Cloudflare TURN); a "
            "checkout page should name every relay in writing.",
            evidence_snippet(text, match.start()),
        ))
    if channel and send and categories:
        findings.append(make_finding(
            file_name, CHECK_WEBRTC, "critical",
            "Data-channel send combined with payment-field "
            "references (" + ", ".join(sorted(categories)) + ") "
            "in the same script: the complete exfiltration shape "
            "of the published case -- form data read locally and "
            "sent over the data channel.",
            evidence_snippet(text, send.start()),
        ))
    return findings


def check_harvesting(file_name, text):
    findings = []
    categories = field_categories(text)
    reads = FIELD_READ_RE.search(text)
    broad = has_broad_capture(text)
    outbound = outbound_channels(text)
    if len(categories) >= 2 and outbound:
        findings.append(make_finding(
            file_name, CHECK_HARVEST, "high",
            "Payment-field references (" + ", ".join(
                sorted(categories)) + ") combined with an "
            "outbound channel (" + ", ".join(outbound) + ") in "
            "the same script: the harvesting shape of the "
            "published case, which read card data as typed, "
            "before payment validation.",
            evidence_snippet(text, reads.start() if reads else 0),
        ))
    elif broad and outbound:
        findings.append(make_finding(
            file_name, CHECK_HARVEST, "high",
            "Form-wide input capture (every input on the form "
            "observed) combined with an outbound channel ("
            + ", ".join(outbound) + "): a capture net over the "
            "checkout form with a way out of the page.",
            evidence_snippet(text, BROAD_CAPTURE_RES[0].search(text).start()
                             if BROAD_CAPTURE_RES[0].search(text) else 0),
        ))
    elif len(categories) >= 2 and broad:
        findings.append(make_finding(
            file_name, CHECK_HARVEST, "medium",
            "Payment-field references (" + ", ".join(
                sorted(categories)) + ") combined with form-wide "
            "input capture, with no outbound channel in the "
            "supplied files. The capture half of the harvesting "
            "shape stands in the supplied code; the outbound "
            "half may live in a file not supplied.",
            evidence_snippet(text, reads.start() if reads else 0),
        ))
    return findings


def check_code_delivery(file_name, text):
    findings = []
    eval_match = EVAL_RE.search(text)
    function_match = FUNCTION_CTOR_RE.search(text)
    digest_match = DIGEST_RE.search(text)
    if eval_match:
        findings.append(make_finding(
            file_name, CHECK_CODE_DELIVERY, "high",
            "eval() executes code held in a string. The "
            "published skimmer arrived in chunks and was "
            "assembled with eval, so no single delivered file "
            "held the readable payload.",
            evidence_snippet(text, eval_match.start()),
        ))
    if function_match:
        findings.append(make_finding(
            file_name, CHECK_CODE_DELIVERY, "high",
            "Function constructor builds executable code from a "
            "string -- the same assemble-at-runtime shape as "
            "eval, and a common skimmer delivery step.",
            evidence_snippet(text, function_match.start()),
        ))
    if digest_match and (eval_match or function_match):
        findings.append(make_finding(
            file_name, CHECK_CODE_DELIVERY, "high",
            "SHA-256 digest computed (subtle.digest) in a script "
            "that also assembles code with eval or the Function "
            "constructor: integrity-checked chunk assembly, the "
            "exact delivery shape of the published case.",
            evidence_snippet(text, digest_match.start()),
        ))
    create_match = CREATE_SCRIPT_RE.search(text)
    if create_match and (
        SCRIPT_SRC_ASSIGN_RE.search(text) or APPEND_RE.search(text)
    ):
        findings.append(make_finding(
            file_name, CHECK_CODE_DELIVERY, "high",
            "Script element created and inserted from code: a "
            "script tag written by script loads whatever the "
            "remote end serves at run time, and the tag never "
            "appears in the page source a reviewer reads.",
            evidence_snippet(text, create_match.start()),
        ))
    return findings


def check_script_shapes(file_name, text):
    findings = []
    findings.extend(check_webrtc(file_name, text))
    findings.extend(check_harvesting(file_name, text))
    findings.extend(check_code_delivery(file_name, text))
    return findings


# ---------------------------------------------------------------------------
# Check 5 -- delivery routes on a page
# ---------------------------------------------------------------------------

def extract_script_inventory(text):
    """List every external script src on a page."""
    inventory = []
    for match in SCRIPT_SRC_RE.finditer(text):
        src = match.group(1).strip()
        inventory.append({
            "src": src,
            "remote": bool(REMOTE_SRC_RE.match(src)),
        })
    return inventory


def _img_is_hidden(tag):
    lowered = tag.lower()
    if "hidden" in lowered:
        return True
    if 'width="0"' in lowered or "width='0'" in lowered:
        return True
    if 'height="0"' in lowered or "height='0'" in lowered:
        return True
    style = re.search(r"style\s*=\s*[\"']([^\"']*)[\"']", lowered)
    if style and (
        "display:none" in style.group(1).replace(" ", "")
        or "visibility:hidden" in style.group(1).replace(" ", "")
    ):
        return True
    return False


def check_delivery_routes(file_name, text):
    findings = []
    for match in IMG_TAG_RE.finditer(text):
        tag = match.group(0)
        if "onerror" not in tag.lower():
            continue
        hidden = _img_is_hidden(tag)
        findings.append(make_finding(
            file_name, CHECK_ROUTE, "high",
            "Image tag with an onerror handler"
            + (" on a hidden image" if hidden else "")
            + ": the published case hid a script loader in the "
            "onerror handler of an image carried by a "
            "cookie-consent banner configuration. An image error "
            "handler has no legitimate reason to load code on a "
            "checkout page.",
            evidence_snippet(text, match.start()),
        ))
    for item in extract_script_inventory(text):
        if item["remote"]:
            findings.append(make_finding(
                file_name, CHECK_ROUTE, "medium",
                "Third-party script on a checkout page: "
                + item["src"] + ". The published case rode "
                "legitimate third parties (an altered marketing "
                "pixel and a consent banner). Every remote script "
                "on a payment page runs with full access to the "
                "form and needs a named owner.",
                "script src: " + item["src"],
            ))
    return findings


# ---------------------------------------------------------------------------
# Check 6 -- CSP posture
# ---------------------------------------------------------------------------

def extract_csp_meta(text):
    """Return the CSP declared in a meta tag, or None."""
    tag_match = CSP_META_RE.search(text)
    if not tag_match:
        return None
    content_match = CONTENT_ATTR_RE.search(tag_match.group(0))
    if not content_match:
        return None
    value = content_match.group(1)
    if value is None:
        value = content_match.group(2)
    return value.strip()


def parse_csp(csp_text):
    """Parse a CSP string into a directive dict."""
    directives = {}
    if not csp_text:
        return directives
    for part in csp_text.split(";"):
        tokens = part.strip().split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = tokens[1:]
    return directives


def csp_findings_for(csp_text, source_label, file_name):
    findings = []
    directives = parse_csp(csp_text)
    connect_src = directives.get("connect-src")
    if connect_src is None:
        findings.append(make_finding(
            file_name, CHECK_CSP, "medium",
            "CSP supplied (" + source_label + ") declares no "
            "connect-src. Per the source's named preventive "
            "control, a strict connect-src on payment pages is "
            "what blocks the two setup requests of the "
            "published chain; without the directive, connection "
            "targets fall back to weaker defaults.",
            "CSP: " + (csp_text[:110] if csp_text else "(empty)"),
        ))
    elif "*" in connect_src:
        findings.append(make_finding(
            file_name, CHECK_CSP, "medium",
            "CSP connect-src is a wildcard. A wildcard "
            "connect-src permits the relay setup call the "
            "source names as the one ordinary web request in "
            "the chain; the preventive control only holds when "
            "connect-src names exact hosts.",
            "connect-src: " + " ".join(connect_src),
        ))
    return findings


# ---------------------------------------------------------------------------
# File scanning
# ---------------------------------------------------------------------------

def is_html_file(path, text):
    if path.lower().endswith(HTML_EXTENSIONS):
        return True
    lowered = text.lower()
    return "<html" in lowered or "<script" in lowered


def scan_text(file_name, text, html_page):
    """Run every content check over one supplied file's text."""
    findings = []
    findings.extend(check_indicators(file_name, text))
    inventory = []
    if html_page:
        inventory = extract_script_inventory(text)
        findings.extend(check_delivery_routes(file_name, text))
        for block in INLINE_SCRIPT_RE.findall(text):
            findings.extend(check_script_shapes(file_name, block))
    else:
        findings.extend(check_script_shapes(file_name, text))
    return findings, inventory


def collect_input_files(paths):
    """Expand file and directory arguments into a sorted file list."""
    files = []
    for raw in paths:
        if os.path.isdir(raw):
            for root, dir_names, file_names in os.walk(raw):
                dir_names.sort()
                for name in sorted(file_names):
                    if name.lower().endswith(TEXT_EXTENSIONS):
                        files.append(os.path.join(root, name))
        elif os.path.isfile(raw):
            files.append(raw)
        else:
            raise ValueError("No such file or directory: " + raw)
    return sorted(files)


def verdict_for(findings):
    severities = {item["severity"] for item in findings}
    if "critical" in severities:
        return VERDICT_INDICATORS
    if severities:
        return VERDICT_SUSPICIOUS
    return VERDICT_CLEAN


def scan_files(paths, csp_flag=None):
    """Scan supplied files and build the full result object."""
    files = collect_input_files(paths)
    if not files:
        raise ValueError(
            "No scannable files found (looked for "
            + ", ".join(TEXT_EXTENSIONS) + ")."
        )
    all_findings = []
    inventory = []
    csp_text = None
    csp_source = None
    saw_page = False
    for path in files:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        html_page = is_html_file(path, text)
        if html_page:
            saw_page = True
        findings, page_inventory = scan_text(path, text, html_page)
        all_findings.extend(findings)
        for item in page_inventory:
            entry = dict(item)
            entry["page"] = path
            inventory.append(entry)
        if html_page and csp_text is None:
            meta = extract_csp_meta(text)
            if meta:
                csp_text = meta
                csp_source = "meta tag in " + path
    if csp_flag:
        csp_text = csp_flag
        csp_source = "--csp flag"
    csp_summary = {
        "present": csp_text is not None,
        "source": csp_source,
        "connect_src": None,
    }
    if csp_text is not None:
        directives = parse_csp(csp_text)
        csp_summary["connect_src"] = directives.get("connect-src")
        anchor = files[0] if files else "(no files)"
        all_findings.extend(
            csp_findings_for(csp_text, csp_source, anchor)
        )
    elif saw_page:
        all_findings.append(make_finding(
            files[0], CHECK_CSP, "medium",
            "No Content-Security-Policy found in the supplied "
            "checkout page files and none supplied with --csp. "
            "Per the source's named preventive control, a strict "
            "CSP connect-src on payment pages blocks the two "
            "setup requests of the published chain; a page with "
            "no CSP carries no such block. A CSP delivered as an "
            "HTTP header will not appear in saved page files -- "
            "supply the header value with --csp to have the "
            "posture judged.",
            "no CSP meta tag in supplied pages",
        ))
    all_findings.sort(
        key=lambda item: (
            SEVERITY_ORDER.get(item["severity"], 3),
            item["file"],
            item["check"],
        )
    )
    return {
        "tool": "checkout-skimmer-scan",
        "case": CASE_SOURCE,
        "case_url": CASE_URL,
        "files_scanned": files,
        "findings": all_findings,
        "inventory": inventory,
        "csp": csp_summary,
        "verdict": verdict_for(all_findings),
        "caveat": CAVEAT,
    }


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_human(result):
    print("Checkout skimmer scan -- case: " + result["case"])
    print("Files scanned: %d" % len(result["files_scanned"]))
    for path in result["files_scanned"]:
        print("  - " + path)
    print("")
    if result["findings"]:
        print("Findings: %d" % len(result["findings"]))
        for item in result["findings"]:
            print(
                "[%s] %s -- %s"
                % (item["severity"].upper(), item["check"], item["file"])
            )
            print("  " + item["detail"])
            print("  Evidence: " + item["evidence"])
    else:
        print("Findings: none.")
    print("")
    print("External script inventory (every src on supplied pages):")
    if result["inventory"]:
        for item in result["inventory"]:
            kind = "third-party (remote)" if item["remote"] else "first-party path"
            print("  [%s] %s -- %s" % (item["page"], item["src"], kind))
    else:
        print("  (no external script tags in supplied pages)")
    print("")
    csp = result["csp"]
    if csp["present"]:
        print(
            "CSP: present (source: %s); connect-src: %s"
            % (
                csp["source"],
                " ".join(csp["connect_src"]) if csp["connect_src"]
                else "absent",
            )
        )
    else:
        print("CSP: none found in supplied pages and none supplied.")
    print("")
    print("VERDICT: " + result["verdict"])
    print(result["caveat"])
    print(
        "Route note: the published case also rode a tampered "
        "file on the retailer's own CDN. A first-party script "
        "file earns no clean pass from the inventory line -- "
        "supply the CDN file itself as an input file and the "
        "shape checks judge the content."
    )


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Checkout skimmer detection checker (Black Friday "
            "2026 WebRTC skimmer case, InfoHawk Nov 27, 2026). "
            "Local-only static analysis: reads operator-supplied "
            "checkout page HTML and script files, or a directory "
            "of them. No network calls, no live fetching."
        )
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Checkout page HTML files, script files, or directories.",
    )
    parser.add_argument(
        "--csp",
        dest="csp",
        default=None,
        help=(
            "CSP header or meta value to judge, for pages whose "
            "policy arrives as an HTTP header and never appears "
            "in saved files."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result = scan_files(args.paths, csp_flag=args.csp)
    except (ValueError, OSError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print_human(result)
    if result["verdict"] == VERDICT_INDICATORS:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())

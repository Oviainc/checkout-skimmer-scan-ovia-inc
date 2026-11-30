#!/usr/bin/env python3
"""Offline unit tests for skimmer_scan.

Run with: python3 -m unittest test_skimmer_scan -v
Standard library only. No network access.
"""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import skimmer_scan as checker

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(HERE, "samples")
POISONED_PAGE = os.path.join(SAMPLES, "poisoned-checkout.html")
POISONED_JS = os.path.join(SAMPLES, "poisoned-skimmer.js")
CLEAN_PAGE = os.path.join(SAMPLES, "clean-checkout.html")


def findings_for(check_name, findings):
    return [item for item in findings if item["check"] == check_name]


def severities(findings):
    return {item["severity"] for item in findings}


def scan_snippet(text, name="snippet.js", html_page=False):
    findings, _inventory = checker.scan_text(name, text, html_page)
    return findings


class IndicatorTests(unittest.TestCase):
    def test_every_published_string_is_critical(self):
        for literal in checker.INDICATOR_STRINGS:
            findings = checker.check_indicators(
                "x.js", "var marker = '" + literal + "';"
            )
            hits = findings_for(checker.CHECK_INDICATORS, findings)
            self.assertEqual(len(hits), 1, literal)
            self.assertEqual(hits[0]["severity"], "critical", literal)
            self.assertIn(literal, hits[0]["detail"], literal)

    def test_indicator_match_is_case_insensitive(self):
        findings = checker.check_indicators("x.js", "var a = 'KGHRTC';")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "critical")

    def test_evidence_snippet_carries_line_number(self):
        findings = checker.check_indicators(
            "x.js", "first line\nsecond quickfetch line\n"
        )
        self.assertIn("line 2", findings[0]["evidence"])
        self.assertIn("quickfetch", findings[0]["evidence"])

    def test_s3_pattern_without_skimmer_name_is_high(self):
        text = (
            "var s = 'https://shop-assets.s3.eu-west-1.amazonaws.com"
            "/checkout/helper.js';"
        )
        findings = checker.check_indicators("x.js", text)
        hits = findings_for(checker.CHECK_INDICATORS, findings)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "high")
        self.assertIn("S3", hits[0]["detail"])

    def test_s3_pattern_with_skimmer_name_not_double_counted(self):
        text = (
            "var s = 'https://retail-assets.s3.amazonaws.com"
            "/checkout/gtage.js';"
        )
        findings = checker.check_indicators("x.js", text)
        hits = findings_for(checker.CHECK_INDICATORS, findings)
        # One critical finding for the gtage.js literal; the S3
        # finding is suppressed for the same URL.
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], "critical")
        self.assertIn("gtage.js", hits[0]["detail"])

    def test_plain_text_has_no_indicators(self):
        findings = checker.check_indicators(
            "x.js", "var total = price * quantity;"
        )
        self.assertEqual(findings, [])


class WebRtcTests(unittest.TestCase):
    def test_peer_connection_alone_is_high(self):
        findings = checker.check_webrtc(
            "x.js", "var pc = new RTCPeerConnection(cfg);"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["check"], checker.CHECK_WEBRTC)

    def test_data_channel_is_critical(self):
        text = (
            "var pc = new RTCPeerConnection(cfg);\n"
            "var dc = pc.createDataChannel('data');\n"
        )
        findings = checker.check_webrtc("x.js", text)
        self.assertIn("critical", severities(findings))

    def test_turn_configuration_is_high(self):
        text = (
            "var pc = new RTCPeerConnection({iceServers: "
            "[{urls: 'turn:turn.example.net:3478'}]});"
        )
        findings = checker.check_webrtc("x.js", text)
        turn_hits = [
            item for item in findings if "TURN" in item["detail"]
        ]
        self.assertEqual(len(turn_hits), 1)
        self.assertEqual(turn_hits[0]["severity"], "high")

    def test_stun_only_has_no_turn_finding(self):
        text = (
            "var pc = new RTCPeerConnection({iceServers: "
            "[{urls: 'stun:stun.example.net:3478'}]});"
        )
        findings = checker.check_webrtc("x.js", text)
        self.assertFalse(
            any("TURN" in item["detail"] for item in findings)
        )

    def test_send_with_field_references_is_critical(self):
        text = (
            "var pc = new RTCPeerConnection(cfg);\n"
            "var dc = pc.createDataChannel('data');\n"
            "var n = document.querySelector('#card-number').value;\n"
            "var e = document.querySelector('#cc-exp').value;\n"
            "dc.send(n + e);\n"
        )
        findings = checker.check_webrtc("x.js", text)
        send_hits = [
            item for item in findings if "send" in item["detail"]
        ]
        self.assertEqual(len(send_hits), 1)
        self.assertEqual(send_hits[0]["severity"], "critical")

    def test_no_webrtc_no_findings(self):
        findings = checker.check_webrtc(
            "x.js", "var x = new XMLHttpRequest();"
        )
        self.assertEqual(findings, [])


class HarvestingTests(unittest.TestCase):
    def test_fields_plus_outbound_is_high(self):
        text = (
            "var n = document.querySelector('#card-number').value;\n"
            "var c = document.querySelector('#cvv').value;\n"
            "fetch('/collect', {method: 'POST', body: n + c});\n"
        )
        findings = checker.check_harvesting("x.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("card number", findings[0]["detail"])
        self.assertIn("cvv", findings[0]["detail"])

    def test_broad_capture_plus_beacon_is_high(self):
        text = (
            "document.querySelectorAll('input').forEach(function (f) {\n"
            "  f.addEventListener('input', function () {\n"
            "    navigator.sendBeacon('/c', f.value);\n"
            "  });\n"
            "});\n"
        )
        findings = checker.check_harvesting("x.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("Form-wide", findings[0]["detail"])

    def test_fields_and_capture_without_outbound_is_medium(self):
        text = (
            "var n = document.querySelector('#card-number');\n"
            "var e = document.querySelector('#expiry');\n"
            "document.querySelectorAll('input').forEach(function (f) {\n"
            "  f.addEventListener('change', function () {});\n"
            "});\n"
        )
        findings = checker.check_harvesting("x.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")

    def test_single_field_local_formatting_is_clean(self):
        # The clean sample pattern: one field, one listener, no
        # outbound channel, no broad capture net.
        text = (
            "var num = document.getElementById('card-number');\n"
            "num.value = num.value.replace(/[^\\d]/g, '');\n"
        )
        findings = checker.check_harvesting("x.js", text)
        self.assertEqual(findings, [])

    def test_field_categories_detected(self):
        cats = checker.field_categories(
            "card-number cc-exp cvv expiry security code"
        )
        self.assertEqual(cats, {"card number", "expiry", "cvv"})


class CodeDeliveryTests(unittest.TestCase):
    def test_eval_is_high(self):
        findings = checker.check_code_delivery("x.js", "eval(code);")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_function_constructor_is_high(self):
        findings = checker.check_code_delivery(
            "x.js", "var f = new Function('return 1');"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_digest_with_eval_is_chunk_assembly(self):
        text = (
            "crypto.subtle.digest('SHA-256', bytes).then(run);\n"
            "eval(assembled);\n"
        )
        findings = checker.check_code_delivery("x.js", text)
        digest_hits = [
            item for item in findings if "digest" in item["detail"]
        ]
        self.assertEqual(len(digest_hits), 1)
        self.assertEqual(digest_hits[0]["severity"], "high")
        self.assertIn("integrity-checked", digest_hits[0]["detail"])

    def test_digest_alone_has_no_finding(self):
        text = "crypto.subtle.digest('SHA-256', bytes).then(log);"
        findings = checker.check_code_delivery("x.js", text)
        self.assertEqual(findings, [])

    def test_dynamic_script_insertion_is_high(self):
        text = (
            "var s = document.createElement('script');\n"
            "s.src = 'https://cdn.example.net/x.js';\n"
            "document.head.appendChild(s);\n"
        )
        findings = checker.check_code_delivery("x.js", text)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_create_element_without_insertion_is_clean(self):
        text = "var d = document.createElement('div');"
        findings = checker.check_code_delivery("x.js", text)
        self.assertEqual(findings, [])


class DeliveryRouteTests(unittest.TestCase):
    def test_hidden_image_onerror_is_high(self):
        html = (
            '<img src="/spacer.png" width="0" height="0" '
            'style="display:none" onerror="loadIt()">'
        )
        findings = checker.check_delivery_routes("p.html", html)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("hidden", findings[0]["detail"])

    def test_visible_image_onerror_is_high(self):
        html = '<img src="/hero.png" onerror="retry()">'
        findings = checker.check_delivery_routes("p.html", html)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")

    def test_plain_image_is_clean(self):
        html = '<img src="/hero.png" alt="Hero">'
        findings = checker.check_delivery_routes("p.html", html)
        self.assertEqual(findings, [])

    def test_remote_script_is_medium_and_inventoried(self):
        html = (
            '<script src="https://pixels.example.net/p.js"></script>'
            '<script src="/assets/app.js"></script>'
        )
        findings = checker.check_delivery_routes("p.html", html)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        inventory = checker.extract_script_inventory(html)
        self.assertEqual(len(inventory), 2)
        self.assertTrue(inventory[0]["remote"])
        self.assertFalse(inventory[1]["remote"])

    def test_protocol_relative_src_counts_as_remote(self):
        inventory = checker.extract_script_inventory(
            '<script src="//cdn.example.net/x.js"></script>'
        )
        self.assertTrue(inventory[0]["remote"])


class CspTests(unittest.TestCase):
    def test_parse_csp_directives(self):
        directives = checker.parse_csp(
            "default-src 'self'; connect-src 'self' https://pay.example"
        )
        self.assertEqual(directives["default-src"], ["'self'"])
        self.assertEqual(
            directives["connect-src"], ["'self'", "https://pay.example"]
        )

    def test_parse_empty_csp(self):
        self.assertEqual(checker.parse_csp(""), {})
        self.assertEqual(checker.parse_csp(None), {})

    def test_extract_meta_with_quoted_values(self):
        html = (
            '<meta http-equiv="Content-Security-Policy" '
            'content="default-src \'self\'; connect-src \'self\'">'
        )
        csp = checker.extract_csp_meta(html)
        self.assertIsNotNone(csp)
        directives = checker.parse_csp(csp)
        self.assertEqual(directives["connect-src"], ["'self'"])

    def test_extract_meta_absent_returns_none(self):
        self.assertIsNone(
            checker.extract_csp_meta("<html><head></head></html>")
        )

    def test_strict_connect_src_has_no_finding(self):
        findings = checker.csp_findings_for(
            "default-src 'self'; connect-src 'self'", "flag", "p.html"
        )
        self.assertEqual(findings, [])

    def test_missing_connect_src_is_medium(self):
        findings = checker.csp_findings_for(
            "default-src 'self'", "flag", "p.html"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("connect-src", findings[0]["detail"])

    def test_wildcard_connect_src_is_medium(self):
        findings = checker.csp_findings_for(
            "connect-src *", "flag", "p.html"
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "medium")
        self.assertIn("wildcard", findings[0]["detail"])

    def test_page_without_any_csp_is_medium(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".html", delete=False
        ) as handle:
            handle.write(
                "<html><head><title>t</title></head>"
                "<body><form></form></body></html>"
            )
            path = handle.name
        try:
            result = checker.scan_files([path])
            csp_hits = findings_for(
                checker.CHECK_CSP, result["findings"]
            )
            self.assertEqual(len(csp_hits), 1)
            self.assertEqual(csp_hits[0]["severity"], "medium")
            self.assertEqual(
                result["verdict"], checker.VERDICT_SUSPICIOUS
            )
        finally:
            os.unlink(path)

    def test_csp_flag_judged_for_script_only_scan(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".js", delete=False
        ) as handle:
            handle.write("var total = 1 + 2;")
            path = handle.name
        try:
            result = checker.scan_files([path], csp_flag="connect-src *")
            csp_hits = findings_for(
                checker.CHECK_CSP, result["findings"]
            )
            self.assertEqual(len(csp_hits), 1)
            self.assertEqual(result["csp"]["source"], "--csp flag")
        finally:
            os.unlink(path)


class SampleScanTests(unittest.TestCase):
    def test_poisoned_js_verdict_indicators(self):
        result = checker.scan_files([POISONED_JS])
        self.assertEqual(result["verdict"], checker.VERDICT_INDICATORS)
        checks_seen = {item["check"] for item in result["findings"]}
        self.assertIn(checker.CHECK_INDICATORS, checks_seen)
        self.assertIn(checker.CHECK_WEBRTC, checks_seen)
        self.assertIn(checker.CHECK_HARVEST, checks_seen)
        self.assertIn(checker.CHECK_CODE_DELIVERY, checks_seen)

    def test_poisoned_page_verdict_indicators(self):
        result = checker.scan_files([POISONED_PAGE])
        self.assertEqual(result["verdict"], checker.VERDICT_INDICATORS)
        checks_seen = {item["check"] for item in result["findings"]}
        self.assertIn(checker.CHECK_ROUTE, checks_seen)
        self.assertIn(checker.CHECK_CSP, checks_seen)

    def test_poisoned_page_inventory_lists_every_src(self):
        result = checker.scan_files([POISONED_PAGE])
        srcs = [item["src"] for item in result["inventory"]]
        self.assertEqual(len(srcs), 3)
        self.assertIn(
            "https://connect.marketingpixel.example/pixel.js", srcs
        )
        self.assertIn("/assets/checkout.js", srcs)
        remote = [item for item in result["inventory"] if item["remote"]]
        self.assertEqual(len(remote), 2)

    def test_clean_page_is_clean(self):
        result = checker.scan_files([CLEAN_PAGE])
        self.assertEqual(result["verdict"], checker.VERDICT_CLEAN)
        self.assertEqual(result["findings"], [])
        self.assertEqual(len(result["inventory"]), 2)
        self.assertTrue(
            all(not item["remote"] for item in result["inventory"])
        )
        self.assertEqual(result["csp"]["connect_src"], ["'self'"])

    def test_directory_scan_finds_poisoned_files(self):
        result = checker.scan_files([SAMPLES])
        self.assertEqual(result["verdict"], checker.VERDICT_INDICATORS)
        self.assertEqual(len(result["files_scanned"]), 3)

    def test_result_carries_caveat(self):
        result = checker.scan_files([CLEAN_PAGE])
        self.assertIn("supplied files only", result["caveat"])
        self.assertIn("tag-manager", result["caveat"])


class CliTests(unittest.TestCase):
    def run_cli(self, argv):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            code = checker.main(argv)
        return code, buffer.getvalue()

    def test_cli_poisoned_exit_1(self):
        code, out = self.run_cli([POISONED_PAGE, POISONED_JS])
        self.assertEqual(code, 1)
        self.assertIn("VERDICT: INDICATORS FOUND", out)
        self.assertIn("External script inventory", out)

    def test_cli_clean_exit_0(self):
        code, out = self.run_cli([CLEAN_PAGE])
        self.assertEqual(code, 0)
        self.assertIn(
            "VERDICT: NO PATTERNS FOUND ON SUPPLIED FILES", out
        )
        self.assertIn("Standing caveat", out)

    def test_cli_suspicious_only_exit_0(self):
        with tempfile.NamedTemporaryFile(
            "w", suffix=".html", delete=False
        ) as handle:
            handle.write(
                "<html><head>"
                '<script src="https://pixels.example.net/p.js">'
                "</script></head><body></body></html>"
            )
            path = handle.name
        try:
            code, out = self.run_cli([path])
            self.assertEqual(code, 0)
            self.assertIn("VERDICT: SUSPICIOUS PATTERNS", out)
        finally:
            os.unlink(path)

    def test_cli_json_parseable(self):
        code, out = self.run_cli([POISONED_JS, "--json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], checker.VERDICT_INDICATORS)
        self.assertTrue(payload["findings"])
        self.assertEqual(
            payload["findings"][0]["severity"], "critical"
        )

    def test_cli_json_clean(self):
        code, out = self.run_cli([CLEAN_PAGE, "--json"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], checker.VERDICT_CLEAN)
        self.assertEqual(payload["findings"], [])

    def test_cli_missing_path_exit_2(self):
        code = checker.main(["/nonexistent/nope.html"])
        self.assertEqual(code, 2)

    def test_cli_no_args_is_usage_error(self):
        with self.assertRaises(SystemExit) as caught:
            checker.main([])
        self.assertEqual(caught.exception.code, 2)

    def test_cli_csp_flag_accepted(self):
        code, out = self.run_cli(
            [CLEAN_PAGE, "--csp", "connect-src 'self'"]
        )
        self.assertEqual(code, 0)
        self.assertIn("VERDICT: NO PATTERNS FOUND", out)


class LocalOnlyTests(unittest.TestCase):
    def test_no_network_or_process_modules_in_source(self):
        path = os.path.join(HERE, "skimmer_scan.py")
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("socket", "urllib", "requests", "http.client",
                       "ftplib", "telnetlib", "subprocess"):
            self.assertNotIn("import " + banned, source, banned)
            self.assertNotIn("from " + banned, source, banned)

    def test_no_process_spawn_calls_in_source(self):
        path = os.path.join(HERE, "skimmer_scan.py")
        with open(path, "r", encoding="utf-8") as handle:
            source = handle.read()
        for banned in ("os.system", "os.popen", "popen(", "spawnl"):
            self.assertNotIn(banned, source, banned)


if __name__ == "__main__":
    unittest.main()

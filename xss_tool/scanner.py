"""Core XSS scanning engine — injects payloads and analyses reflection."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import requests

from . import config, utils
from .utils import reflect_in_response, detect_reflection_context


@dataclass
class XSSFinding:
    """A single confirmed or potential XSS vulnerability."""

    param: str
    method: str  # GET / POST
    payload: str
    url: str
    reflected: bool = False
    executable: bool = False
    contexts: list[str] = field(default_factory=list)
    note: str = ""


@dataclass
class ScanResult:
    """Overall result of an XSS scan."""

    target_url: str
    total_params: int
    total_payloads: int
    findings: list[XSSFinding] = field(default_factory=list)
    waf_detected: bool = False
    waf_name: str | None = None
    waf_evidence: str = ""
    sanitization_detected: bool = False

    @property
    def vulnerable_params(self) -> list[str]:
        return list({f.param for f in self.findings if f.executable})

    @property
    def has_executable(self) -> bool:
        return any(f.executable for f in self.findings)


class Scanner:
    """Reflected XSS scanner."""

    def __init__(self, url: str, cookies: dict[str, str] | None = None) -> None:
        self.url = url
        self.cookies = cookies or {}
        self.session = utils.build_session(cookies)
        self.base, self.path, self.params = utils.parse_url(url)

    def scan(self) -> ScanResult:
        """Run the full scan and return results."""
        all_params = self._collect_params()

        result = ScanResult(
            target_url=self.url,
            total_params=len(all_params),
            total_payloads=0,
        )

        if not all_params:
            print("[!] No query parameters found. Checking for forms ...")
            all_params = self._check_forms()
            if not all_params:
                print("[!] No input vectors found — nothing to test.")
                return result

        print(f"[*] Parameters to test: {list(all_params.keys())}")
        print(f"[*] Testing {len(config.BASIC_PAYLOADS)} basic payloads"
              f", {len(config.EVENT_HANDLER_PAYLOADS)} event-handler payloads"
              f", {len(config.TAG_BREAK_PAYLOADS)} tag-break payloads\n")

        # ---- Phase 1: Basic detection with primary payloads ----
        self._test_payload_sets(result, all_params)

        # ---- Phase 2: WAF detection ----
        result.waf_detected, result.waf_name, result.waf_evidence = self._detect_waf()

        # ---- Phase 3: WAF bypass attempt if blocked ----
        if result.waf_detected and not result.has_executable:
            print("\n[*] WAF detected, attempting bypass payloads...")
            self._test_waf_bypass(result, all_params)

        return result

    # ----------------------------------------------------------
    # Internal helpers
    # ----------------------------------------------------------

    def _collect_params(self) -> dict[str, str]:
        """Gather all GET params from the URL."""
        _, _, params = utils.parse_url(self.url)
        return params

    def _check_forms(self) -> dict[str, str]:
        """Check the target page for forms and extract inputs."""
        # Fetch page without params
        params = {k: "" for k in self.params}
        resp = utils.make_request(self.session, self.base, self.path, params)
        if resp is None:
            return {}
        forms = utils.analyse_forms(resp.text, self.base)
        inputs: dict[str, str] = {}
        for form in forms:
            for inp in form["inputs"]:
                if inp["name"] and inp["type"] not in ("submit", "button", "hidden"):
                    inputs[inp["name"]] = ""
        return inputs

    def _test_payload_sets(self, result: ScanResult, params: dict[str, str]) -> None:
        """Iterate payload groups and test each."""
        payload_groups: list[tuple[str, list[str]]] = [
            ("Basic", config.BASIC_PAYLOADS),
            ("Event Handler", config.EVENT_HANDLER_PAYLOADS),
            ("Tag Break", config.TAG_BREAK_PAYLOADS),
        ]

        for group_name, payloads in payload_groups:
            result.total_payloads += len(payloads) * len(params)
            for payload in payloads:
                findings = self._test_payload(payload, params, group_name)
                result.findings.extend(findings)
                # Stop early if we already have an exploitable finding for EACH param
                if all(
                    any(f.param == p and f.executable for f in result.findings)
                    for p in params
                ):
                    return

    def _test_waf_bypass(self, result: ScanResult, params: dict[str, str]) -> None:
        """Test WAF bypass payloads."""
        result.total_payloads += len(config.WAF_BYPASS_PAYLOADS) * len(params)
        for payload in config.WAF_BYPASS_PAYLOADS:
            findings = self._test_payload(payload, params, "WAF Bypass")
            result.findings.extend(findings)
            if result.has_executable:
                break

    def _test_payload(self, payload: str, params: dict[str, str], category: str) -> list[XSSFinding]:
        """Test a single payload against all params. Returns list of findings."""
        findings: list[XSSFinding] = []

        for param, original_value in params.items():
            # Replace the parameter value with the payload
            test_params = dict(params)
            test_params[param] = payload

            resp = utils.make_request(self.session, self.base, self.path, test_params)
            if resp is None:
                continue

            finding = self._analyse_response(param, payload, test_params, resp, category)
            findings.append(finding)

            # Verbose output
            if finding.executable:
                print(f"  [+] [{category}] {param}: {payload[:60]}  --> EXECUTABLE")
            elif finding.reflected:
                print(f"  [~] [{category}] {param}: {payload[:60]}  --> reflected (not executable)")

        return findings

    def _analyse_response(
        self,
        param: str,
        payload: str,
        test_params: dict[str, str],
        resp: requests.Response,
        category: str,
    ) -> XSSFinding:
        """Analyze a response for XSS reflection and exploitability."""
        response_text = resp.text
        test_url = utils.build_url(self.base, self.path, test_params)

        finding = XSSFinding(
            param=param,
            method="GET",
            payload=payload,
            url=test_url,
        )

        # Check reflection
        if not reflect_in_response(payload, response_text):
            return finding

        finding.reflected = True
        finding.contexts = detect_reflection_context(payload, response_text)

        # Determine if alert(1) would actually execute
        finding.executable = self._is_executable(payload, response_text, finding.contexts)
        if finding.executable:
            finding.note = "Payload reflected; alert(1) can execute."

        return finding

    def _is_executable(self, payload: str, response_text: str, contexts: list[str]) -> bool:
        """
        Heuristic: is the reflected payload likely to execute alert(1)?
        Checks:
        1. Raw <script> tag reflected and NOT HTML-encoded.
        2. Event handler injected into an attribute context.
        3. Tag-break that creates a new element with event handler.
        """
        # Must not be fully sanitized
        if utils.has_html_sanitization(payload, response_text):
            return False

        # Check if <script>alert(1)</script> appears raw
        if "<script" in payload.lower() and "alert(1)" in payload:
            # The script tag must appear exactly as-is in the response
            if payload in response_text:
                # Heuristic: if the payload appears raw and includes a complete
                # script block, it should execute.
                return True

        # Check event-handler injection
        event_handlers = [
            "onerror", "onmouseover", "onclick", "onfocus",
            "onload", "ontoggle", "onstart",
        ]
        for handler in event_handlers:
            if handler in payload.lower() and "alert(1)" in payload:
                if "attribute" in contexts or "html_tag" in contexts:
                    if not utils.has_html_sanitization(payload, response_text):
                        return True

        # Check href/URL context
        if "href" in contexts and "javascript:" in payload.lower():
            if "javascript:" in response_text.lower():
                return True

        # Generic reflection + "> breaking patterns
        if any(ctx in contexts for ctx in ("html_body", "html_tag", "attribute")):
            if payload in response_text:
                if any(handler in response_text.lower() for handler in event_handlers):
                    return True

        return False

    # ----------------------------------------------------------
    # WAF / Firewall detection (passive)
    # ----------------------------------------------------------

    def _detect_waf(self) -> tuple[bool, str | None, str]:
        """
        Send a test request with an obvious XSS payload and check response
        for WAF signatures. Only flags as WAF when the response is abnormal
        (error status, blocked content, or sanitised output).
        """
        test_params = dict(self.params)
        first_param = next(iter(test_params), None)
        if first_param is None:
            return False, None, ""

        test_params[first_param] = "<script>alert(1)</script>"
        resp = utils.make_request(self.session, self.base, self.path, test_params)
        if resp is None:
            return False, None, ""

        evidence_parts: list[str] = []
        body = resp.text
        headers_text = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())

        # Check status code — abnormal codes suggest a WAF block
        if resp.status_code in (403, 406, 429, 501):
            evidence_parts.append(f"HTTP {resp.status_code}")

        # Only match WAF signatures when the response looks blocked
        is_abnormal = (
            resp.status_code != 200
            or len(body) < 200
            or "block" in body.lower()
            or "denied" in body.lower()
            or "forbidden" in body.lower()
        )

        if is_abnormal:
            for waf_name, patterns in config.WAF_SIGNATURES.items():
                for pattern in patterns:
                    if re.search(pattern, body, re.IGNORECASE) or re.search(pattern, headers_text, re.IGNORECASE):
                        evidence_parts.append(f"matched '{pattern}' in response")
                        evidence = "; ".join(evidence_parts)
                        return True, waf_name, evidence

        # Heuristic: response body drastically changed / very short
        if len(body) < 200 and resp.status_code != 200:
            evidence_parts.append(f"short response ({len(body)} bytes) with status {resp.status_code}")
            evidence = "; ".join(evidence_parts)
            return True, "Unknown WAF", evidence

        # Check for HTML sanitization that might indicate a server-side filter
        if utils.has_html_sanitization("<script>alert(1)</script>", body):
            return True, "Input Filter (server-side sanitization)", "HTML entities detected in reflected output"

        return False, None, ""

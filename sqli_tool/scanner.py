"""SQL injection scanner — detects vulnerabilities via error, boolean, time, and UNION techniques."""

import re
import time
import html

import requests

from . import config
from .utils import (
    build_session,
    parse_url_params,
    build_url,
    make_request,
    detect_db_type,
)


class ScanResult:
    """Holds the result of a vulnerability scan."""

    def __init__(self) -> None:
        self.vulnerable: bool = False
        self.vuln_param: str | None = None
        self.method: str | None = None       # error, boolean, time, union
        self.db_type: str | None = None
        self.payload: str | None = None
        self.details: str = ""
        self.union_cols: int = 0            # number of columns (union method)

    def __repr__(self) -> str:
        return (
            f"ScanResult(vulnerable={self.vulnerable}, param={self.vuln_param!r}, "
            f"method={self.method!r}, db_type={self.db_type!r})"
        )


class Scanner:
    """SQL injection scanner."""

    def __init__(self, url: str, cookies: dict | None = None) -> None:
        self.url = url
        self.cookies = cookies
        self.session = build_session(cookies)
        self.base, self.path, self.params = parse_url_params(url)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def scan(self) -> ScanResult:
        """Run all detection methods and return the best result."""
        details_parts: list[str] = []
        best: ScanResult | None = None

        # Run all four methods; prefer union > error > boolean > time
        for method_fn in (
            self._scan_union_based,
            self._scan_error_based,
            self._scan_boolean_based,
            self._scan_time_based,
        ):
            result = method_fn()
            if result.details:
                details_parts.append(result.details)
            if result.vulnerable and best is None:
                best = result

        if best is not None:
            return best

        combined = ScanResult()
        combined.details = "\n".join(details_parts)
        return combined

    # ------------------------------------------------------------------
    # Error-based detection
    # ------------------------------------------------------------------

    def _scan_error_based(self) -> ScanResult:
        result = ScanResult()

        for param_name in self.params:
            original_value = self.params[param_name]
            for payload in config.ERROR_PAYLOADS:
                test_params = dict(self.params)
                test_params[param_name] = payload
                resp = make_request(self.session, self.base, self.path, test_params)
                if resp is None:
                    continue

                for pattern in config.DB_ERROR_PATTERNS:
                    if re.search(pattern, resp.text, re.IGNORECASE):
                        result.vulnerable = True
                        result.vuln_param = param_name
                        result.method = "error"
                        result.payload = payload
                        result.db_type = result.db_type or detect_db_type(resp.text)
                        result.details = (
                            f"[ERROR-BASED] Parameter '{param_name}' is injectable. "
                            f"Payload: {payload}"
                        )
                        return result

        result.details = "[ERROR-BASED] No SQL errors detected."
        return result

    # ------------------------------------------------------------------
    # Boolean-based blind detection
    # ------------------------------------------------------------------

    def _scan_boolean_based(self) -> ScanResult:
        result = ScanResult()
        baseline = make_request(
            self.session, self.base, self.path, self.params
        )
        if baseline is None:
            result.details = "[BOOLEAN] Baseline request failed."
            return result
        baseline_text, baseline_len = baseline.text, len(baseline.text)

        for param_name in self.params:
            for true_payload, false_payload in config.BOOLEAN_PAYLOADS:
                test_params = dict(self.params)
                test_params[param_name] = true_payload
                true_resp = make_request(
                    self.session, self.base, self.path, test_params
                )
                if true_resp is None:
                    continue

                test_params = dict(self.params)
                test_params[param_name] = false_payload
                false_resp = make_request(
                    self.session, self.base, self.path, test_params
                )
                if false_resp is None:
                    continue

                len_diff = abs(len(true_resp.text) - len(false_resp.text))
                if len_diff > 20 or (
                    baseline_text not in true_resp.text
                    and baseline_text not in false_resp.text
                ):
                    result.vulnerable = True
                    result.vuln_param = param_name
                    result.method = "boolean"
                    result.payload = true_payload
                    result.details = (
                        f"[BOOLEAN] Parameter '{param_name}' shows "
                        f"differential response. True/False len diff: {len_diff}"
                    )
                    return result

        result.details = "[BOOLEAN] No differential response detected."
        return result

    # ------------------------------------------------------------------
    # Time-based blind detection
    # ------------------------------------------------------------------

    def _scan_time_based(self) -> ScanResult:
        result = ScanResult()

        # Measure baseline response time
        start = time.time()
        make_request(self.session, self.base, self.path, self.params)
        baseline_time = time.time() - start

        for param_name in self.params:
            for payload_tpl in config.TIME_PAYLOADS:
                payload = payload_tpl.format(sleep=config.TIME_SLEEP)
                test_params = dict(self.params)
                test_params[param_name] = payload

                start = time.time()
                make_request(self.session, self.base, self.path, test_params)
                elapsed = time.time() - start

                if elapsed >= config.TIME_SLEEP:
                    result.vulnerable = True
                    result.vuln_param = param_name
                    result.method = "time"
                    result.payload = payload
                    result.details = (
                        f"[TIME-BASED] Parameter '{param_name}' is injectable. "
                        f"Response took {elapsed:.1f}s (baseline: {baseline_time:.1f}s)"
                    )
                    return result

        result.details = "[TIME-BASED] No time delay detected."
        return result

    # ------------------------------------------------------------------
    # UNION-based detection
    # ------------------------------------------------------------------

    def _scan_union_based(self) -> ScanResult:
        result = ScanResult()
        baseline = make_request(
            self.session, self.base, self.path, self.params
        )
        if baseline is None:
            result.details = "[UNION] Baseline request failed."
            return result

        baseline_text = baseline.text

        for param_name in self.params:
            for i in range(1, 21):
                # Build a UNION payload that injects a distinguishable string
                marker = "XSQrLiMARKERrX"
                columns = ",".join([f"'{marker}'"] * i)

                for prefix in config.UNION_PAYLOADS:
                    payload = f"0 {prefix}{columns}-- -"
                    test_params = dict(self.params)
                    test_params[param_name] = payload
                    resp = make_request(
                        self.session, self.base, self.path, test_params
                    )
                    if resp is None:
                        continue

                    if marker in resp.text:
                        # Ensure the marker appears in normal output, not in error text
                        is_error = any(
                            re.search(p, resp.text, re.IGNORECASE)
                            for p in config.DB_ERROR_PATTERNS
                        )
                        if is_error:
                            continue

                        result.vulnerable = True
                        result.vuln_param = param_name
                        result.method = "union"
                        result.payload = payload
                        result.details = (
                            f"[UNION] Parameter '{param_name}' is injectable. "
                            f"Columns found: {i}"
                        )
                        result.union_cols = i
                        return result

        result.details = "[UNION] No UNION injection detected."
        return result

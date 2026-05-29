#!/usr/bin/env python3
"""Reflected XSS Detection & WAF Bypass Tool.

Usage:
    python xss_tool.py
    python xss_tool.py --url "http://target/page.php?name=test"
    python xss_tool.py -u "http://target/search.php?q=test" -c "session=abc123; security=low"
    python xss_tool.py --bypass-only
    python xss_tool.py --login
"""

import argparse
import re
import sys
from urllib.parse import unquote

import requests

from xss_tool.config import DEFAULT_URL, DEFAULT_COOKIES, TIMEOUT, USER_AGENT
from xss_tool.scanner import Scanner
from xss_tool.waf_bypass import WAFBypassAnalyser


def parse_cookies(raw: str) -> dict[str, str]:
    cookies: dict[str, str] = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            key, value = part.split("=", 1)
            cookies[key.strip()] = value.strip()
    return cookies


def format_cookie_string(cookies: dict[str, str]) -> str:
    return "; ".join(f"{k}={v}" for k, v in cookies.items())


def print_banner() -> None:
    print("=" * 60)
    print("  Reflected XSS Detection Tool")
    print("=" * 60)


def dvwa_login(
    base_url: str,
    username: str = "admin",
    password: str = "password",
) -> dict[str, str] | None:
    """Log into DVWA and return cookies dict on success, None on failure."""
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})

    login_url = f"{base_url}/login.php"

    # Step 1: GET login page to grab the CSRF token
    try:
        r = session.get(login_url, timeout=TIMEOUT)
    except requests.RequestException:
        print(f"[!] Cannot reach {base_url} — is the server running?")
        return None

    # Extract user_token from the login form
    token_match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", r.text)
    if not token_match:
        print("[!] Could not find CSRF token on login page. Is DVWA running?")
        return None
    user_token = token_match.group(1)

    # Step 2: POST login
    login_data = {
        "username": username,
        "password": password,
        "Login": "Login",
        "user_token": user_token,
    }
    try:
        r = session.post(login_url, data=login_data, timeout=TIMEOUT)
    except requests.RequestException:
        print("[!] Login request failed.")
        return None

    # Step 3: Set security to low
    security_url = f"{base_url}/security.php"
    r = session.get(security_url, timeout=TIMEOUT)
    token_match = re.search(r"name=['\"]user_token['\"]\s+value=['\"]([^'\"]+)['\"]", r.text)
    if token_match:
        user_token = token_match.group(1)
        session.post(
            security_url,
            data={"security": "low", "seclev_submit": "Submit", "user_token": user_token},
            timeout=TIMEOUT,
        )
    else:
        security_url_alt = f"{base_url}/vulnerabilities/xss_r/"
        r = session.get(security_url_alt, timeout=TIMEOUT)

    # Extract cookies
    cookies: dict[str, str] = {}
    for cookie in session.cookies:
        cookies[cookie.name] = cookie.value

    print(f"[+] DVWA login successful — PHPSESSID={cookies.get('PHPSESSID', '?')}, security=low")
    return cookies


def print_banner() -> None:
    print("=" * 60)
    print("  Reflected XSS Detection Tool")
    print("=" * 60)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Reflected XSS Detection & WAF Bypass Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python xss_tool.py
  python xss_tool.py --login
  python xss_tool.py -u "http://target.com/search.php?q=test"
  python xss_tool.py -u "http://target/form.php?name=" -c "PHPSESSID=abc; security=low"
  python xss_tool.py --bypass-only
        """,
    )
    parser.add_argument(
        "-u", "--url",
        default=DEFAULT_URL,
        help="Target URL with query parameters",
    )
    parser.add_argument(
        "-c", "--cookie",
        default=None,
        help="Cookie string (e.g. 'PHPSESSID=xxx; security=low')",
    )
    parser.add_argument(
        "--login",
        action="store_true",
        help="Auto-login to DVWA (admin/password) and get a fresh session",
    )
    parser.add_argument(
        "--username",
        default="admin",
        help="DVWA username (default: admin)",
    )
    parser.add_argument(
        "--password",
        default="password",
        help="DVWA password (default: password)",
    )
    parser.add_argument(
        "--bypass-only",
        action="store_true",
        help="Skip scan, only run WAF bypass analysis",
    )
    parser.add_argument(
        "-p", "--param",
        default=None,
        help="Only test a specific parameter (default: test all)",
    )
    args = parser.parse_args()

    # ---- Cookie resolution ----
    if args.cookie:
        cookies = parse_cookies(args.cookie)
    else:
        cookies = dict(DEFAULT_COOKIES)

    url = args.url

    print_banner()

    # ---- Auto-login if requested ----
    if args.login:
        base = re.match(r"(https?://[^/]+)", url)
        base_url = base.group(1) if base else "http://127.0.0.1"
        new_cookies = dvwa_login(base_url, args.username, args.password)
        if new_cookies is None:
            sys.exit(1)
        cookies = new_cookies
        # Also set security=low explicitly
        cookies.setdefault("security", "low")

    print(f"\n[*] Target URL : {unquote(url)}")
    print(f"[*] Cookies    : {cookies}")
    print()

    # ---- Bypass-only mode ----
    if args.bypass_only:
        analyser = WAFBypassAnalyser(url, cookies)
        analysis = analyser.run_analysis()
        analyser.print_report(analysis)
        return

    # ---- Full scan ----
    print("[Phase 1] Scanning for Reflected XSS vulnerabilities...\n")
    scanner = Scanner(url, cookies)

    # If user specified a single param, restrict the scanner
    if args.param:
        scanner.params = {args.param: scanner.params.get(args.param, "")}

    result = scanner.scan()

    # ---- Print scan results ----
    print(f"\n{'=' * 60}")
    print("  Scan Results")
    print(f"{'=' * 60}")
    print(f"  Params tested  : {result.total_params}")
    print(f"  Payloads sent  : {result.total_payloads}")
    print(f"  Findings       : {len(result.findings)}")
    print(f"  Executable XSS : {len([f for f in result.findings if f.executable])}")
    print()

    if result.sanitization_detected:
        print("[!] HTML sanitization detected — payloads are HTML-encoded.")

    if result.waf_detected:
        print(f"[!] WAF / Firewall detected: {result.waf_name}")
        if result.waf_evidence:
            print(f"    Evidence: {result.waf_evidence}")
        print()

    # Show findings
    executable_findings = [f for f in result.findings if f.executable]
    reflected_findings = [f for f in result.findings if f.reflected and not f.executable]
    no_reflection = [f for f in result.findings if not f.reflected]

    if executable_findings:
        print(f"[+] EXECUTABLE XSS FOUND ({len(executable_findings)} payloads):")
        seen = set()
        for f in executable_findings:
            key = (f.param, f.payload)
            if key not in seen:
                seen.add(key)
                print(f"    Param  : {f.param}")
                print(f"    Payload: {f.payload}")
                print(f"    Context: {', '.join(f.contexts) if f.contexts else 'unknown'}")
                if f.note:
                    print(f"    Note   : {f.note}")
                print()
    elif reflected_findings:
        print(f"[~] Payloads reflected but NOT executable ({len(reflected_findings)}):")
        print(f"    The payload is reflected but HTML-sanitized or in a non-executable context.")
        for f in reflected_findings[:5]:
            print(f"    - {f.param}: {f.payload[:60]}")
        print()
    else:
        print("[-] No reflection detected for any payload.")
        if result.waf_detected:
            print("    WAF may be blocking all requests — see bypass analysis below.")
        print()

    # ---- WAF Bypass Analysis (if relevant) ----
    if result.waf_detected or result.sanitization_detected or not executable_findings:
        print(f"{'=' * 60}")
        print("  WAF Bypass Analysis")
        print(f"{'=' * 60}")
        analyser = WAFBypassAnalyser(url, cookies, result.waf_name)
        analysis = analyser.run_analysis()
        analyser.print_report(analysis)

        # Verify recommended PoCs against the target
        print("[*] Verifying recommended PoCs against target...\n")
        pocs = analysis["effective_pocs"]
        if pocs:
            scan_params = dict(scanner.params)
            first_param = next(iter(scanner.params), "q")
            for i, poc in enumerate(pocs[:10], 1):
                params = {first_param: poc}
                resp = scanner.session.get(
                    f"{scanner.base}{scanner.path}",
                    params=params,
                    timeout=15,
                )
                from xss_tool.utils import reflect_in_response, has_html_sanitization
                if reflect_in_response(poc, resp.text):
                    if not has_html_sanitization(poc, resp.text):
                        print(f"  [+] PoC #{i} EXECUTABLE: {poc[:70]}")
                    else:
                        print(f"  [~] PoC #{i} reflected (sanitized): {poc[:70]}")
                else:
                    print(f"  [-] PoC #{i} blocked/not reflected: {poc[:70]}")
        print()

    print("=" * 60)
    print("  Done.")
    print("=" * 60)


if __name__ == "__main__":
    main()

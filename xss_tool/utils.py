"""HTTP request utilities and HTML/reflection analysis helpers."""

import re
from html import unescape
from urllib.parse import urlparse, parse_qs, parse_qsl, urlencode, urlunparse

import requests

from .config import TIMEOUT, USER_AGENT


def build_session(cookies: dict[str, str] | None = None) -> requests.Session:
    """Create a requests.Session with default headers and optional cookies."""
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT, "Accept": "text/html,application/xhtml+xml,*/*"})
    if cookies:
        for key, value in cookies.items():
            session.cookies.set(key, value)
    return session


def parse_url(url: str) -> tuple[str, str, dict[str, str]]:
    """
    Parse a URL into (base, path, params_dict).
    Each param value is the FIRST occurrence (no lists).
    """
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    params = dict(parse_qsl(parsed.query, keep_blank_values=True))
    return base, parsed.path, params


def build_url(base: str, path: str, params: dict[str, str]) -> str:
    """Build a full URL from base, path, and query parameters."""
    encoded = urlencode(params, doseq=True)
    parsed = urlparse(f"{base}{path}")
    result = parsed._replace(query=encoded)
    return result.geturl()


def make_request(
    session: requests.Session,
    base: str,
    path: str,
    params: dict[str, str],
    method: str = "GET",
    data: dict[str, str] | None = None,
) -> requests.Response | None:
    """Send a GET or POST request with given parameters."""
    url = f"{base}{path}"
    try:
        if method.upper() == "POST":
            resp = session.post(url, data=data or params, timeout=TIMEOUT)
        else:
            resp = session.get(url, params=params, timeout=TIMEOUT)
        return resp
    except requests.RequestException:
        return None


def reflect_in_response(payload: str, response_text: str) -> bool:
    """Check whether the raw payload appears (even partially) in the response."""
    # Check raw reflection
    if payload in response_text:
        return True
    # Check HTML-decoded reflection
    decoded = unescape(response_text)
    if payload in decoded:
        return True
    return False


def detect_reflection_context(payload: str, response_text: str) -> list[str]:
    """
    Determine where the payload was reflected in the HTML source.
    Returns a list of context labels: 'script', 'attribute', 'html_tag', 'html_body', 'href', 'comment'.
    """
    contexts = []
    idx = response_text.find(payload)
    if idx == -1:
        idx = unescape(response_text).find(payload)

    if idx == -1:
        return contexts

    # Grab surrounding text for context analysis
    start = max(idx - 200, 0)
    end = min(idx + len(payload) + 200, len(response_text))
    snippet = response_text[start:end]
    payload_pos = idx - start

    # Check contexts
    # Inside a script tag?
    if re.search(r'<script[^>]*>', snippet[:payload_pos]) and not re.search(r'</script>', snippet[:payload_pos]):
        contexts.append("script")
    # Inside an HTML attribute value?
    attr_match = re.search(r'''<[^>]*?\b\w+\s*=\s*["'][^"']*$''', snippet[:payload_pos])
    if attr_match:
        contexts.append("attribute")
        # More specific: href?
        if re.search(r'href\s*=\s*["\'][^"\']*$', snippet[:payload_pos]):
            contexts.append("href")
    # Inside an HTML tag?
    if re.search(r'<[a-zA-Z][^>]*$', snippet[:payload_pos]) and not re.search(r'>', snippet[:payload_pos]):
        contexts.append("html_tag")
    # Inside a comment?
    if "<!--" in snippet[:payload_pos] and "-->" not in snippet[:payload_pos]:
        contexts.append("comment")
    # Default: in body text
    if not contexts:
        contexts.append("html_body")

    return contexts


def has_html_sanitization(payload: str, response_text: str) -> bool:
    """
    Check if the payload appears to have been HTML-sanitized.
    Returns True if sanitization is detected (e.g., < becomes &lt;).
    """
    dangerous = ["<script>", "</script>", "<img", "<svg", "onerror", "onmouseover"]
    sanitized_map = {
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#x27;",
    }
    # If payload has tags but response has none, sanitization likely occurred
    has_tags = any(tag in payload.lower() for tag in ["<script", "<img", "<svg", "onerror="])
    if has_tags:
        # Check if the response shows HTML-encoded versions
        if any(entity in response_text for entity in sanitized_map.values()):
            return True
    return False


def extract_reflected_value(payload: str, response_text: str) -> str | None:
    """Try to extract the exact reflected value of the payload from the response."""
    idx = response_text.find(payload)
    if idx == -1:
        decoded = unescape(response_text)
        idx = decoded.find(payload)
        if idx != -1:
            return payload
        return None
    return payload


def analyse_forms(response_text: str, base: str) -> list[dict]:
    """
    Extract all forms from the HTML and return their details.
    Each form dict has: action, method, inputs (list of {name, type}).
    """
    forms = []
    form_pattern = re.compile(
        r'<form[^>]*?(?:action\s*=\s*["\']([^"\']+)["\'])?[^>]*?(?:method\s*=\s*["\']([^"\']+)["\'])?[^>]*>',
        re.IGNORECASE | re.DOTALL,
    )
    input_pattern = re.compile(
        r'<(?:input|textarea|select)[^>]*?(?:name\s*=\s*["\']([^"\']+)["\'])?[^>]*?(?:type\s*=\s*["\']([^"\']+)["\'])?[^>]*>',
        re.IGNORECASE | re.DOTALL,
    )

    for form_match in form_pattern.finditer(response_text):
        action = form_match.group(1) or ""
        method = (form_match.group(2) or "GET").upper()
        form_end = response_text.find("</form>", form_match.end())
        form_content = response_text[form_match.end():form_end] if form_end != -1 else ""

        inputs = []
        for inp in input_pattern.finditer(form_content):
            inputs.append({
                "name": inp.group(1) or "",
                "type": inp.group(2) or "text",
            })

        forms.append({
            "action": action,
            "method": method,
            "inputs": inputs,
        })

    return forms

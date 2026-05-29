"""Utility functions for HTTP requests, URL parsing, and response analysis."""

import re
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

import requests

from .config import TIMEOUT, USER_AGENT


def build_session(cookies: dict | None = None) -> requests.Session:
    """Create a requests.Session with default headers and optional cookies."""
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    if cookies:
        for key, value in cookies.items():
            session.cookies.set(key, value)
    return session


def parse_url_params(url: str) -> tuple[str, str, dict]:
    """
    Parse a URL into its base, path, and query parameters.

    Returns (base_url, path, params_dict).
    """
    parsed = urlparse(url)
    base = f"{parsed.scheme}://{parsed.netloc}"
    query_params = parse_qs(parsed.query, keep_blank_values=True)
    params = {k: v[0] if v else "" for k, v in query_params.items()}
    return base, parsed.path, params


def build_url(base: str, path: str, params: dict) -> str:
    """Build a full URL from base, path, and query parameters."""
    encoded = urlencode(params, doseq=True)
    return urlunparse(("", "", path, "", encoded, "")).replace(":///", "://")


def make_request(
    session: requests.Session,
    base: str,
    path: str,
    params: dict,
) -> requests.Response | None:
    """Send a GET request with given parameters."""
    url = f"{base}{path}"
    try:
        resp = session.get(url, params=params, timeout=TIMEOUT)
        return resp
    except requests.RequestException:
        return None


def detect_db_type(text: str) -> str | None:
    """Detect database type from error message text."""
    patterns = {
        "MySQL": r"(SQL syntax.*MySQL|Warning.*mysql_|MySQLSyntaxErrorException|valid MySQL result)",
        "PostgreSQL": r"(PostgreSQL.*ERROR|Warning.*\Wpg_|valid PostgreSQL result)",
        "SQLite": r"(SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite)",
        "MSSQL": r"(Microsoft OLE DB|Unclosed quotation mark|SQL Server|ODBC SQL Server)",
        "Oracle": r"(Oracle error|Oracle.*Driver|Warning.*\Woci_|Warning.*\Wora_)",
    }
    for db_type, pattern in patterns.items():
        if re.search(pattern, text, re.IGNORECASE):
            return db_type
    return None


def get_placeholder_count(db_type: str | None) -> str:
    """Return a comma-separated placeholder list based on DB type."""
    return "1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20"

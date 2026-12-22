"""Which NVD products the local mirror covers. Only these are ever synced (no full-NVD download)."""

from __future__ import annotations

import re

_TOKEN = re.compile(r"^[a-z0-9][a-z0-9_.+~-]{0,63}$")

# (vendor, product, why). Tokens are NVD CPE vendor/product names. Some products exist under two
# vendors in NVD's history (nginx, bootstrap); both are synced and the data decides which is used.
DEFAULT_PRODUCTS: tuple[tuple[str, str, str], ...] = (
    ("apache", "http_server", "T1 Apache httpd 2.4.49"),
    ("nginx", "nginx", "T2 nginx 1.20.0, T4/T5 nginx (older vendor name)"),
    ("f5", "nginx", "T2 nginx 1.20.0, T4/T5 nginx (newer vendor name)"),
    ("apache", "tomcat", "T3 Tomcat 9.0.30"),
    ("jquery", "jquery", "T4 jQuery 3.4.1, T5 jQuery 3.7.1"),
    ("getbootstrap", "bootstrap", "T4 Bootstrap 3.3.7"),
    ("twitter", "bootstrap", "T4 Bootstrap 3.3.7 (older vendor name)"),
    ("php", "php", "extra"),
    ("openssl", "openssl", "extra"),
    ("apache", "log4j", "extra (Log4Shell golden tests)"),
    ("jenkins", "jenkins", "extra"),
    ("wordpress", "wordpress", "extra"),
)


def parse_product_token(token: str) -> tuple[str, str]:
    """``"apache:http_server"`` -> ``("apache", "http_server")``. Raises ``ValueError``."""
    parts = token.strip().lower().split(":")
    if len(parts) != 2 or not all(_TOKEN.match(part) for part in parts):
        raise ValueError(
            f"bad product {token!r}: expected vendor:product using a-z 0-9 _ . + ~ - "
            "(for example apache:http_server)"
        )
    return parts[0], parts[1]


def is_safe_token(value: str) -> bool:
    return bool(_TOKEN.match(value))

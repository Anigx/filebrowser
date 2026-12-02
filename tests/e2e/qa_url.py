"""Validate the disposable HTTP target used by the Compose browser checks."""

import os
from urllib.parse import urlsplit


def loopback_base_url():
    base = os.environ.get("QA_BASE_URL", "http://localhost:8000")
    target = urlsplit(base)
    if (target.scheme != "http" or target.hostname not in ("localhost", "127.0.0.1")
            or target.port is None or target.username is not None
            or target.query or target.fragment):
        raise ValueError("QA_BASE_URL must be an explicit HTTP loopback URL")
    return base.rstrip("/")

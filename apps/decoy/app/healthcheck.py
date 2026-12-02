"""Container healthcheck: GET the loopback-only health port. Exit 0 if healthy.

    python -m app.healthcheck
"""

from __future__ import annotations

import http.client
import os
import sys


def main() -> int:
    port = int(os.environ.get("DECOY_HEALTH_PORT", "") or 9109)
    try:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
        conn.request("GET", "/healthz")
        ok = conn.getresponse().status == 200
        conn.close()
    except OSError:
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())

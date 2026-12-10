"""python -m ledgerline.attacker: serve the API8 attacker page on another origin (127.0.0.1:9000)."""

import functools
import http.server
import os
from pathlib import Path


def main() -> None:
    host = os.environ.get("ATTACKER_HOST", "127.0.0.1")
    port = int(os.environ.get("ATTACKER_PORT", "9000"))
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(Path(__file__).parent))
    with http.server.ThreadingHTTPServer((host, port), handler) as server:
        print(f"Attacker page on http://{host}:{port}/ (target the wallet with ?target=...)")
        server.serve_forever()


if __name__ == "__main__":
    main()

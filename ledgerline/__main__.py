"""python -m ledgerline: run the lab. Binds to 127.0.0.1 unless LEDGERLINE_HOST says otherwise."""

import os

import uvicorn


def main() -> None:
    host = os.environ.get("LEDGERLINE_HOST", "127.0.0.1")
    port = int(os.environ.get("LEDGERLINE_PORT", "8000"))
    uvicorn.run("ledgerline.app:create_app", factory=True, host=host, port=port)


if __name__ == "__main__":
    main()

# -*- coding: utf-8 -*-
"""Send SHOW signal to running app instance."""

import socket
import sys


def main() -> int:
    s = socket.socket()
    try:
        s.settimeout(0.7)
        if s.connect_ex(("127.0.0.1", 48761)) != 0:
            return 1
        try:
            s.send(b"SHOW")
        except Exception:
            return 1
        return 0
    finally:
        try:
            s.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())


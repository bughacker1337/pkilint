#!/usr/bin/env python3
"""
PoC: malformed Base64 triggers binascii.Error which is not caught by callers
that only handle ValueError (e.g., CLI and REST model validators).
"""

from binascii import Error as BinasciiError

from pkilint import loader


def main() -> None:
    # Invalid padding; base64.b64decode raises binascii.Error.
    payload = "A"

    try:
        loader.load_b64_certificate(payload)
    except ValueError as exc:
        print(f"ValueError handled: {exc}")
    except BinasciiError as exc:
        print(f"Unhandled binascii.Error: {exc}")
    else:
        print("Unexpectedly parsed invalid input.")


if __name__ == "__main__":
    main()

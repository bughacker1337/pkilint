# Security PoCs

This directory contains proof-of-concept scripts that demonstrate security-relevant
issues in pkilint.

## 1) Unhandled Base64 decode errors (DoS / 500s)

The loader uses `base64.b64decode` without catching `binascii.Error`. Callers in the
CLI and REST model layers only catch `ValueError`, so malformed Base64 can escape and
surface as an unhandled exception (CLI traceback / REST 500).

PoC: `poc_invalid_base64_unhandled.py`

## 2) Algorithmic complexity DoS in duplicate detection

Some validators perform duplicate detection with `list.count` inside a loop or
comprehension, which is O(n^2). Crafted inputs with large repeated elements can
trigger excessive CPU usage.

Example validator: `AuthorityInformationAccessUniqueLocationValidator`

PoC: `poc_aia_duplicate_location_dos.py`

## Usage

Run any script with a local Python environment:

  python poc/poc_invalid_base64_unhandled.py
  python poc/poc_aia_duplicate_location_dos.py --count 3000

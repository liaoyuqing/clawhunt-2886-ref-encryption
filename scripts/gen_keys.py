"""Generate the local key material for this project (stdlib only).

Prints shell-ready fragments; never writes a file and never embeds a key in
the repository. Run it once per environment::

    python scripts/gen_keys.py

Copy the printed export lines into your shell (or into .env), then start the
application. Rotating later means generating a new key, adding it to
REF_MASTER_KEYS under the next version, and running scripts/rotate_ref_keys.py.
"""
from __future__ import annotations

import base64
import json
import os
import sys

KEY_BYTES = 32


def _b64key() -> str:
    """Return a fresh base64-encoded 32-byte key (AESGCM/keyspec compliant)."""
    return base64.b64encode(os.urandom(KEY_BYTES)).decode("ascii")


def main() -> int:
    master_keys = {"1": _b64key(), "2": _b64key()}
    phone_hmac_key = _b64key()
    out = sys.stdout
    out.write("# Generated locally; keep these out of git and out of tickets.\n")
    out.write("# v1 is active now; v2 exists so scripts/rotate_ref_keys.py can be exercised.\n")
    out.write("REF_MASTER_KEYS=%s\n" % json.dumps(master_keys, separators=(",", ":")))
    out.write("REF_ACTIVE_KEY_VERSION=1\n")
    out.write("REF_PHONE_HMAC_KEY=%s\n" % phone_hmac_key)
    out.write("REF_KMS_PROVIDER=env\n")
    out.write("# DATABASE_URL=postgresql+psycopg://ref:ref_local_dev_only@127.0.0.1:5432/ref\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""Reproducible PostgreSQL 16 check for the AC2 rotation script at CLI level.

The unit tests exercise rotate() in-process; this script drives the real
command line (scripts/rotate_ref_keys.py) against DATABASE_URL and proves the
两 rework points end to end:

  * soft-deleted payees are rotated as well, and the "remaining old version"
    statistic counts them. A deleted row used to keep the old KEK forever
    while the script still printed remaining_old_version=0;
  * the sweep seals with the TARGET key version even while
    REF_ACTIVE_KEY_VERSION still points at the old key, so a row is never
    stamped with the target version while its ciphertext stays under the old
    KEK.

Layout: 30 payees, 8 of them soft-deleted, all written under key version 1.
Run 1 aborts mid-sweep (--fail-after 12) with the active version still 1.
Run 2 resumes and finishes; run 3 proves idempotency. Verification then walks
every row (soft-deleted included), decrypts it with the new key and proves
that neither the retired KEK nor an impostor key claiming the new version can
open the rotated tokens.

Usage (PostgreSQL 16; both key versions configured, active version on purpose
still the OLD one):

  set REF_MASTER_KEYS / REF_PHONE_HMAC_KEY / DATABASE_URL
  set REF_ACTIVE_KEY_VERSION=1
  python scripts/ac2_rotation_cli_check.py

Exit code 0 = every check passed.
"""
from __future__ import annotations

import os
import subprocess
import sys
import uuid
from pathlib import Path

# Default Windows consoles are cp936/cp1252: printing echoed child output that
# contains replacement characters must not crash the check (it used to raise
# UnicodeEncodeError and exit 1 on a stock console).
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):  # pragma: no cover - non-TextIO streams
        pass

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sqlalchemy import func, select, text, update
from sqlalchemy.orm import sessionmaker

from app.config import Settings, load_settings
from app.crypto.envelope import DecryptionError, decrypt_field, key_version_of
from app.db import init_engine
from app.models import Base, Payee
from app.services import payee_service
from scripts.rotate_ref_keys import SENSITIVE_COLUMNS
TOTAL = 30
SOFT_DELETED = 8
TARGET_VERSION = 2


def _run_rotate(batch, fail_after=None):
    cmd = [sys.executable, str(ROOT / "scripts" / "rotate_ref_keys.py"),
           "--target-version", str(TARGET_VERSION), "--batch", str(batch)]
    if fail_after is not None:
        cmd += ["--fail-after", str(fail_after)]
    # The child prints UTF-8 (PYTHONIOENCODING); decode it the same way so the
    # echoed traceback does not turn into mojibake on a non-UTF-8 console.
    child_env = os.environ.copy()
    child_env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(cmd, cwd=str(ROOT), env=child_env,
                          capture_output=True, text=True, encoding="utf-8",
                          errors="replace")


def _echo(proc):
    for stream in (proc.stdout, proc.stderr):
        body = (stream or "").strip()
        if body:
            print("  " + body.replace("\n", "\n  "))


def main():
    database_url = os.environ.get("DATABASE_URL")
    if not database_url:
        print("DATABASE_URL is not set")
        return 3

    settings = load_settings()
    if settings.active_key_version == TARGET_VERSION:
        print("REF_ACTIVE_KEY_VERSION must still be the OLD version for this check")
        return 3
    if TARGET_VERSION not in settings.master_keys:
        print("target version %d is not present in REF_MASTER_KEYS" % TARGET_VERSION)
        return 3

    engine = init_engine(database_url)
    factory = sessionmaker(bind=engine, expire_on_commit=False, future=True)
    ok = False
    try:
        Base.metadata.drop_all(engine)
        Base.metadata.create_all(engine)

        with factory() as db:
            db_version = db.execute(text("select version()")).scalar_one()
        print("engine=PostgreSQL 16 (see version() below)")

        with factory() as db:
            org_id, site_id = uuid.uuid4(), uuid.uuid4()
            for i in range(TOTAL):
                payee_service.create_payee(
                    db, settings, org_id=org_id, site_id=site_id,
                    name="Vendor %03d" % i,
                    bank_account="400000000000%04d" % i,
                    id_number="11010119900101%04d" % i,
                    phone="1380013%04d" % i,
                )
            all_ids = list(db.execute(select(Payee.id).order_by(Payee.id)).scalars())
            # Spread the soft-deleted rows over the id order so the interrupted
            # batch touches both deleted and live rows.
            deleted_ids = all_ids[::max(1, TOTAL // SOFT_DELETED)][:SOFT_DELETED]
            db.execute(update(Payee).where(Payee.id.in_(deleted_ids))
                       .values(deleted_at=func.now()))
            db.commit()
            soft_before = db.execute(select(func.count()).select_from(Payee)
                                     .where(Payee.deleted_at.is_not(None))).scalar_one()
        print("SEED total=%d soft_deleted=%d seeded_version=%d"
              % (TOTAL, soft_before, settings.active_key_version))

        print("===== ROTATE run #1: interrupted after 12 rows "
              "(REF_ACTIVE_KEY_VERSION=%d, target=%d) ====="
              % (settings.active_key_version, TARGET_VERSION))
        run1 = _run_rotate(batch=10, fail_after=12)
        _echo(run1)
        print("run1_exit=%d (non-zero = simulated interruption as expected)" % run1.returncode)
        if run1.returncode == 0:
            return _fail("run #1 was expected to be interrupted")

        print("===== ROTATE run #2: resume to completion =====")
        run2 = _run_rotate(batch=10)
        _echo(run2)
        print("run2_exit=%d" % run2.returncode)
        if run2.returncode != 0:
            return _fail("resume run did not finish cleanly")

        print("===== ROTATE run #3: idempotent re-run =====")
        run3 = _run_rotate(batch=10)
        _echo(run3)
        print("run3_exit=%d" % run3.returncode)
        if run3.returncode != 0 or "rotated_rows=0" not in (run3.stdout or ""):
            return _fail("third run was not a no-op")

        print("===== VERIFY: all rows including soft-deleted =====")
        v1_only = Settings(master_keys={1: settings.master_keys[1]},
                           active_key_version=1, phone_hmac_key=settings.phone_hmac_key)
        impostor_v2 = Settings(master_keys={TARGET_VERSION: os.urandom(32)},
                               active_key_version=TARGET_VERSION,
                               phone_hmac_key=settings.phone_hmac_key)
        rows_off = tokens_off = decrypt_failures = foreign_opens = 0
        with factory() as db:
            rows = list(db.execute(select(Payee)).scalars())
            soft_after = sum(1 for p in rows if p.deleted_at is not None)
            remaining = db.execute(
                select(func.count()).select_from(Payee)
                .where(Payee.key_version != TARGET_VERSION)
            ).scalar_one()
        for payee in rows:
            if int(payee.key_version) != TARGET_VERSION:
                rows_off += 1
            for col in SENSITIVE_COLUMNS:
                token = getattr(payee, col)
                if token is None:
                    continue
                if key_version_of(token) != TARGET_VERSION:
                    tokens_off += 1
                try:
                    if not decrypt_field(token, settings):
                        decrypt_failures += 1
                except Exception:
                    decrypt_failures += 1
                for foreign in (v1_only, impostor_v2):
                    try:
                        decrypt_field(token, foreign)
                        foreign_opens += 1
                    except DecryptionError:
                        pass
        print("verify total_rows=%d soft_deleted_rows=%d decrypt_failures=%d "
              "rows_off_version=%d tokens_off_version=%d old_key_still_opens=%d"
              % (len(rows), soft_after, decrypt_failures, rows_off, tokens_off, foreign_opens))
        print("remaining_old_version=%d" % remaining)
        print("db_version=%s" % db_version.split(" on ")[0])
        ok = (len(rows) == TOTAL and soft_after == SOFT_DELETED and remaining == 0
              and decrypt_failures == 0 and rows_off == 0 and tokens_off == 0
              and foreign_opens == 0)
        print("RESULT: %s" % ("PASS" if ok else "FAIL"))
        return 0 if ok else 1
    finally:
        try:
            Base.metadata.drop_all(engine)
        except Exception:
            pass


def _fail(message):
    print("RESULT: FAIL %s" % message)
    return 1


if __name__ == "__main__":
    sys.exit(main())

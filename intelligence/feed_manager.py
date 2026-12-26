#!/usr/bin/env python3

"""
NETHUNT - Offline Intelligence Feed Manager
Author: Ajay Chouhan
"""

import argparse
import hashlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import zipfile

from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent

DB = ROOT / "database" / "nethunt.db"
FEEDS = ROOT / "database" / "feeds" / "nvd"
BACKUPS = ROOT / "database" / "backups"

IMPORTER = ROOT / "intelligence" / "import_nvd.py"

SUPPORTED = (".json", ".json.gz", ".json.zip")


def timestamp():

    return datetime.now(timezone.utc).strftime(
        "%Y%m%d_%H%M%S_%f"
    )


def sha256(path):

    digest = hashlib.sha256()

    with path.open("rb") as file:

        for chunk in iter(
            lambda: file.read(1048576), b""
        ):
            digest.update(chunk)

    return digest.hexdigest()


def supported(path):

    return path.name.lower().endswith(SUPPORTED)


def connect_readonly(path):

    return sqlite3.connect(
        path.resolve().as_uri() + "?mode=ro",
        uri=True
    )


def verify_database(path):

    if not path.is_file():
        raise FileNotFoundError(path)

    with connect_readonly(path) as connection:

        integrity = connection.execute(
            "PRAGMA integrity_check"
        ).fetchall()

        foreign_keys = connection.execute(
            "PRAGMA foreign_key_check"
        ).fetchall()

    return integrity == [("ok",)] and not foreign_keys


def list_feeds():

    FEEDS.mkdir(parents=True, exist_ok=True)

    files = sorted(
        path for path in FEEDS.iterdir()
        if path.is_file() and supported(path)
    )

    print("=" * 80)
    print("NETHUNT - LOCAL FEED INVENTORY")
    print("=" * 80)

    if not files:

        print("[!] No local NVD feeds found")

        return 0

    total = 0

    for path in files:

        size = path.stat().st_size

        total += size

        print(f"\nFile   : {path.name}")
        print(f"Size   : {size / 1048576:.2f} MB")
        print(f"SHA256 : {sha256(path)}")

    print("\n" + "=" * 80)
    print(f"Total feeds : {len(files)}")
    print(f"Total size  : {total / 1048576:.2f} MB")

    return 0


def execute_import(path):

    result = subprocess.run(
        [
            sys.executable,
            str(IMPORTER),
            str(path)
        ],
        check=False
    )

    return result.returncode


def import_zip(path):

    print(f"[*] Processing ZIP archive: {path.name}")

    with zipfile.ZipFile(path, "r") as archive:

        members = [
            member for member in archive.infolist()
            if not member.is_dir()
            and member.filename.lower().endswith(".json")
        ]

        if len(members) != 1:

            raise ValueError(
                "Expected exactly one JSON file in ZIP archive"
            )

        member = members[0]

        # Prevent excessive temporary disk consumption.
        maximum_size = 4 * 1024 ** 3

        if member.file_size > maximum_size:

            raise ValueError(
                "Uncompressed feed exceeds 4 GiB limit"
            )

        with tempfile.TemporaryDirectory(
            prefix="nethunt_feed_"
        ) as directory:

            extracted = (
                Path(directory) /
                Path(member.filename).name
            )

            with archive.open(member) as source:

                with extracted.open("wb") as destination:

                    shutil.copyfileobj(
                        source,
                        destination,
                        length=1048576
                    )

            print("[+] Temporary extraction complete")

            return execute_import(extracted)


def import_file(path):

    path = path.resolve()

    if not path.is_file():

        raise FileNotFoundError(path)

    if not supported(path):

        raise ValueError(
            f"Unsupported feed format: {path.name}"
        )

    print(f"\n[*] Feed: {path.name}")
    print(f"[*] SHA256: {sha256(path)}")

    if path.name.lower().endswith(".zip"):

        return import_zip(path)

    return execute_import(path)


def import_all():

    if not FEEDS.is_dir():

        raise FileNotFoundError(FEEDS)

    files = sorted(
        path for path in FEEDS.iterdir()
        if path.is_file() and supported(path)
    )

    if not files:

        print("[-] No supported feeds found")

        return 1

    selected = {}

    # Prefer compressed archives over extracted copies.
    priority = {
        ".json": 1,
        ".json.gz": 2,
        ".json.zip": 3
    }

    for path in files:

        extension = next(
            suffix for suffix in
            (".json.zip", ".json.gz", ".json")
            if path.name.lower().endswith(suffix)
        )

        key = path.name[:-len(extension)]

        previous = selected.get(key)

        if (
            previous is None
            or priority[extension] > previous[0]
        ):

            selected[key] = (
                priority[extension],
                path
            )

    success = 0
    failed = 0

    for index, (_, path) in enumerate(
        selected.values(), 1
    ):

        print(
            f"\n[*] Feed {index}/{len(selected)}"
        )

        try:

            result = import_file(path)

            if result == 0:
                success += 1
            else:
                failed += 1

        except (
            OSError,
            ValueError,
            RuntimeError,
            zipfile.BadZipFile
        ) as error:

            print(f"[-] {error}")

            failed += 1

    print("\n========== BATCH SUMMARY ==========")
    print(f"Successful or unchanged : {success}")
    print(f"Failed                   : {failed}")

    return 0 if failed == 0 else 1


def backup_database():

    if not DB.is_file():

        raise FileNotFoundError(DB)

    BACKUPS.mkdir(parents=True, exist_ok=True)

    destination = (
        BACKUPS /
        f"nethunt_backup_{timestamp()}.db"
    )

    print("[*] Creating consistent SQLite backup")

    source = connect_readonly(DB)

    target = sqlite3.connect(destination)

    try:

        source.backup(target)

    finally:

        target.close()
        source.close()

    if not verify_database(destination):

        raise RuntimeError(
            f"Backup verification failed: {destination}"
        )

    checksum = sha256(destination)

    checksum_file = destination.with_suffix(
        ".db.sha256"
    )

    checksum_file.write_text(
        f"{checksum}  {destination.name}\n",
        encoding="utf-8"
    )

    print(f"[+] Backup created: {destination}")
    print("[+] Backup integrity verified")
    print(f"[+] SHA256: {checksum}")

    return 0


def verify_backup(path):

    path = path.resolve()

    checksum_file = path.with_suffix(
        path.suffix + ".sha256"
    )

    if not checksum_file.is_file():

        raise FileNotFoundError(
            "Backup checksum file missing"
        )

    expected = checksum_file.read_text(
        encoding="utf-8"
    ).split()[0]

    actual = sha256(path)

    if expected != actual:

        print("[-] Backup checksum mismatch")

        return 1

    if not verify_database(path):

        print("[-] Backup database integrity failed")

        return 1

    print("[+] Backup checksum verified")
    print("[+] Backup database integrity verified")

    return 0


def optimize_database():

    if not verify_database(DB):

        raise RuntimeError(
            "Database integrity verification failed"
        )

    before = DB.stat().st_size

    print("[*] Optimizing SQLite database")

    connection = sqlite3.connect(DB)

    try:

        connection.execute("PRAGMA optimize")

        connection.execute("VACUUM")

    finally:

        connection.close()

    after = DB.stat().st_size

    print(f"Before : {before / 1048576:.2f} MB")
    print(f"After  : {after / 1048576:.2f} MB")

    if not verify_database(DB):

        raise RuntimeError(
            "Post-optimization integrity check failed"
        )

    print("[+] Database integrity verified")

    return 0


def main():

    parser = argparse.ArgumentParser(
        description="NETHUNT Offline Feed Manager"
    )

    commands = parser.add_subparsers(
        dest="command",
        required=True
    )

    commands.add_parser("list")

    single = commands.add_parser("import")

    single.add_argument("feed", type=Path)

    commands.add_parser("import-all")

    commands.add_parser("backup")

    verify = commands.add_parser("verify-backup")

    verify.add_argument("backup", type=Path)

    commands.add_parser("optimize")

    try:

        args = parser.parse_args()

        if args.command == "list":

            return list_feeds()

        if args.command == "import":

            return import_file(args.feed)

        if args.command == "import-all":

            return import_all()

        if args.command == "backup":

            return backup_database()

        if args.command == "verify-backup":

            return verify_backup(args.backup)

        if args.command == "optimize":

            return optimize_database()

        return 1

    except (
        OSError,
        ValueError,
        RuntimeError,
        IndexError,
        sqlite3.Error,
        zipfile.BadZipFile
    ) as error:

        print(f"[-] {error}", file=sys.stderr)

        return 1


if __name__ == "__main__":

    sys.exit(main())

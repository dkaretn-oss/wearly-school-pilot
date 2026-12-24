#!/usr/bin/env python3
"""Generate and store a private 32-character WEARLY admin password hash."""

import base64
import hashlib
import json
import re
import secrets
import subprocess
import sys
from pathlib import Path


APP_FILE = Path(__file__).with_name("app.py")
ROUNDS = 600_000
HASH_LINE = re.compile(r'(?m)^PASSWORD_HASH = ("[^"]*")[ \t]*$')


def encode(value):
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def main():
    if sys.platform != "darwin":
        print("This helper uses macOS Clipboard. Run it on the Mac that has the Passwords app.", file=sys.stderr)
        return 1

    source = APP_FILE.read_text(encoding="utf-8")
    match = HASH_LINE.search(source)
    if not match:
        print("Could not find PASSWORD_HASH in app.py.", file=sys.stderr)
        return 1
    current_hash = json.loads(match.group(1))
    if current_hash and input("A hash already exists. Replace it with a new password? [y/N] ").strip().lower() not in {"y", "yes"}:
        print("No changes made.")
        return 1

    password = secrets.token_urlsafe(24)
    if len(password) != 32:
        print("Could not generate the required password length.", file=sys.stderr)
        return 1
    try:
        subprocess.run(["pbcopy"], input=password.encode("ascii"), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.CalledProcessError):
        print("Could not copy the password to Clipboard. No hash was written.", file=sys.stderr)
        return 1

    print("A unique random password with 32 characters is in Clipboard.")
    print("In Passwords, create an entry named WEARLY, paste the password, and save it.")
    try:
        input("After the entry is saved, return here and press Enter to write its hash to app.py. ")
    except (EOFError, KeyboardInterrupt):
        print("\nStopped before writing a hash. The password remains in Clipboard.", file=sys.stderr)
        return 1

    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, ROUNDS, dklen=32)
    password_hash = f"pbkdf2_sha256${ROUNDS}${encode(salt)}${encode(digest)}"
    replacement = "PASSWORD_HASH = " + json.dumps(password_hash, ensure_ascii=True)
    APP_FILE.write_text(source[:match.start()] + replacement + source[match.end():], encoding="utf-8")
    print("Only the PBKDF2 hash was saved in app.py. The plain password was not printed or written to a file.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

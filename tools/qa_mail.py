"""Read-only mail QA for a selected ShieldLark Android debug test installation.

Run without --live for local fixtures on an offline emulator or physical test
phone. This utility never installs packages, changes radio state or sends mail.
Use a dedicated QA device and test mailbox for opt-in provider checks.
"""
import argparse
import getpass
import hashlib
import os
import re
import subprocess
import sys

RUNNER = "app.vigil.security.debug.test/app.vigil.security.DeviceChecks"


def options(provider=None, fixture=None, mailbox=None):
    if provider is None:
        if fixture is not None or mailbox is not None:
            raise ValueError("A mailbox and fixture are only for a live test")
        return {"suite": "mailFixtures"}
    if provider not in ("gmail", "outlook", "imap") or not re.fullmatch(r"[A-Z0-9]{12}", fixture or ""):
        raise ValueError("Specify a provider and the 12-character fixture code")
    address = (mailbox or "").strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+", address):
        raise ValueError("A dedicated mailbox address is required")
    return {"suite": "mailLive", "purpose": "dedicated-test-mailbox", "provider": provider,
            "fixture": fixture, "target": hashlib.sha256(address.encode()).hexdigest()}


def verify(result, suite):
    lines = set(result.stdout.splitlines())
    return result.returncode == 0 and {
        f"INSTRUMENTATION_RESULT: {suite}=passed",
        "INSTRUMENTATION_RESULT: suite=completed",
        "INSTRUMENTATION_CODE: -1",
    }.issubset(lines) and not any(line.startswith(("INSTRUMENTATION_FAILED", "INSTRUMENTATION_RESULT: failure="))
                                  for line in lines)


def run(serial, args):
    if not serial or not re.fullmatch(r"[a-zA-Z0-9_.:\[\]-]+", serial):
        raise ValueError("Select a dedicated test device using ANDROID_SERIAL")
    def adb(*commands):
        return subprocess.run(["adb", "-s", serial, *commands], text=True, capture_output=True, timeout=150)
    state = adb("get-state")
    if state.returncode or state.stdout.strip() != "device":
        raise ValueError("Selected test device unavailable")
    if args["suite"] == "mailFixtures":
        offline = adb("shell", "dumpsys", "connectivity")
        if offline.returncode or not any(row.strip() == "Active default network: none"
                                         for row in offline.stdout.splitlines()):
            raise ValueError("Offline fixtures require a device with no active network")
    extra = [part for key, value in args.items() for part in ("-e", key, value)]
    # Suppress raw device and provider output, even on failure.
    return verify(adb("shell", "am", "instrument", "-w", *extra, RUNNER), args["suite"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", choices=["gmail", "outlook", "imap"],
                        help="Read two preloaded test messages from one dedicated connected QA mailbox")
    parser.add_argument("--fixture", help="Exactly 12 uppercase letters or digits from the fixture subjects")
    args = parser.parse_args()
    try:
        if args.live and not sys.stdin.isatty():
            raise ValueError("Use a terminal to select the dedicated test mailbox")
        address = getpass.getpass("Dedicated QA address (never enter a password): ") if args.live else None
        passed = run(os.environ.get("ANDROID_SERIAL"), options(args.live, args.fixture, address))
    except (EOFError, OSError, subprocess.TimeoutExpired):
        print("Mail QA unavailable. Check the test installation and ADB connection.", file=sys.stderr)
        return 2
    except ValueError as error:
        print(error, file=sys.stderr)
        return 2
    print(("Provider fixture lookup" if args.live else "Offline mail fixtures") +
          (" passed." if passed else " incomplete. Check the profile, fixture and test APK."))
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())

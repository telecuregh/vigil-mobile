"""Read-only Android preflight. Never installs, starts apps or stores device IDs."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
from zipfile import ZipFile, BadZipFile


class Blocked(Exception):
    pass


def run(*args):
    try:
        return subprocess.run(args, capture_output=True, check=True,
                              timeout=30, text=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as err:
        raise Blocked(f"{Path(args[0]).name} failed or timed out") from err


def select_device(devices, serial):
    states = dict(row.split()[:2] for row in devices.splitlines()
                  if '\t' in row and len(row.split()) >= 2)
    if not states:
        raise Blocked('No devices visible to ADB')
    if not serial or serial not in states:
        raise Blocked('Set TEST_SERIAL to an attached physical test device')
    if states[serial] != 'device':
        raise Blocked('Selected device offline or unauthorized')
    if serial.startswith('emulator-'):
        raise Blocked('Emulator selected')
    return serial


def phone():
    serial = select_device(run('adb', 'devices'), os.getenv('TEST_SERIAL'))

    def shell(*command):
        return run('adb', '-s', serial, 'shell', *command)

    props = {key: shell('getprop', 'ro.' + key)
             for key in ('product.manufacturer', 'product.model', 'product.cpu.abilist',
                         'build.version.sdk', 'build.version.release', 'build.id',
                         'hardware', 'kernel.qemu', 'boot.qemu')}
    if ('1' in (props['kernel.qemu'], props['boot.qemu']) or
            props['hardware'] in ('goldfish', 'ranchu', 'cuttlefish') or
            props['product.manufacturer'].lower() != 'samsung' or
            not props['product.model'].upper().startswith('SM-S938') or
            'arm64-v8a' not in props['product.cpu.abilist'].split(',')):
        raise Blocked('Not a recognized Samsung SM-S938 ARM64 candidate')
    features = sorted(line.split(':', 1)[1] for line in shell('pm', 'list', 'features').splitlines()
                      if line.startswith('feature:android.hardware.'))
    battery = shell('dumpsys', 'battery')
    def reading(field):
        match = re.search(r'^\s*' + field + r':\s*(-?\d+)\s*$', battery, re.M)
        return int(match[1]) if match else None

    return dict(properties=props, page_bytes=int(shell('getconf', 'PAGE_SIZE')),
                features=features, battery_level=reading('level'), battery_scale=reading('scale'),
                battery_temperature_tenths_c=reading('temperature'),
                power_saver_setting=shell('settings', 'get', 'global', 'low_power'),
                airplane_mode_setting=shell('settings', 'get', 'global', 'airplane_mode_on'),
                status='candidate inventory only', physical_tests='pending')


def load_alignments(data):
    if data[:6] != b'\x7fELF\x02\x01' or struct.unpack_from('<H', data, 18)[0] != 183:
        raise Blocked('Expected little-endian AArch64 ELF')
    start, = struct.unpack_from('<Q', data, 32)
    stride, count = struct.unpack_from('<HH', data, 54)
    if stride < 56 or start + stride * count > len(data):
        raise Blocked('Invalid ELF program headers')
    result = []
    for i in range(start, start + stride * count, stride):
        kind, _, offset, addr, _, _, _, alignment = struct.unpack_from('<II6Q', data, i)
        if kind == 1:
            if alignment == 0 or alignment & (alignment - 1) or (offset - addr) % alignment:
                raise Blocked('Invalid PT_LOAD alignment')
            result.append(alignment)
    if not result:
        raise Blocked('Missing PT_LOAD')
    return result


def apk(path, sdk):
    run(sdk / 'zipalign', '-c', '-P', '16', '4', path)
    cert = run(sdk / 'apksigner', 'verify', '--print-certs', path)
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    with ZipFile(path) as archive:
        libs = {n: min(load_alignments(archive.read(n))) for n in archive.namelist()
                if n.startswith('lib/arm64-v8a/') and n.endswith('.so')}
    if not libs:
        raise Blocked('No ARM64 libraries found')
    return dict(file=path.name, sha256=digest.hexdigest(), zipalign_16k=True,
                certificate_sha256=re.findall(r'certificate SHA-256 digest: (\w+)', cert),
                minimum_load_alignment=libs, aligned_16k=min(libs.values()) >= 16384)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apk', nargs='+', type=Path, help='Check local APKs instead of device')
    parser.add_argument('--build-tools', type=Path, default=Path(os.getenv('ANDROID_HOME',
                        str(Path.home() / 'android-sdk'))) / 'build-tools/36.0.0')
    args = parser.parse_args()
    report = {'utc': datetime.now(timezone.utc).isoformat()}
    code = 0
    try:
        if args.apk:
            report['artifacts'] = [apk(path, args.build_tools) for path in args.apk]
            if not all(entry['aligned_16k'] for entry in report['artifacts']):
                code = 1
        else:
            report.update(phone())
    except (Blocked, ValueError, OSError, BadZipFile, struct.error) as err:
        report.update(status='blocked', reason=str(err) if isinstance(err, Blocked) else type(err).__name__)
        code = 2
    print(json.dumps(report, indent=2))
    return code


if __name__ == '__main__':
    sys.exit(main())

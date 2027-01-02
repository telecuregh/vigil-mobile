#!/usr/bin/env python3
"""Checks that the Google Play edition contains only what docs/PLAY-STORE.md declares. No network, no services started.

  python3 tools/audit-play.py                     source and docs, with the manifest merged from the two source files
  python3 tools/audit-play.py --built             also the files of the last `./gradlew :app:bundlePlay`
  python3 tools/audit-play.py --manifest M --mapping M --bundle B    the same, with explicit files

Every permission, component and foreground type must be on the lists below AND named in docs/PLAY-STORE.md, so adding one
to the app means deciding on it, and declaring it, before a Play release. Exit code 1 when anything is wrong.
"""
import argparse
import re
import sys
import struct
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

A = '{http://schemas.android.com/apk/res/android}'
T = '{http://schemas.android.com/tools}'
PKG = 'app.vigil.security'
P = 'android.permission.'

# What the Play edition may ask for.
PERMISSIONS = {P + n for n in '''READ_PHONE_STATE READ_CALL_LOG RECEIVE_SMS READ_CONTACTS CAMERA RECORD_AUDIO FOREGROUND_SERVICE
FOREGROUND_SERVICE_MICROPHONE FOREGROUND_SERVICE_MEDIA_PROJECTION POST_NOTIFICATIONS PACKAGE_USAGE_STATS
HIDE_OVERLAY_WINDOWS SYSTEM_ALERT_WINDOW INTERNET ACCESS_NETWORK_STATE RECEIVE_BOOT_COMPLETED USE_BIOMETRIC VIBRATE
QUERY_ADVANCED_PROTECTION_MODE ACCESS_FINE_LOCATION ACCESS_COARSE_LOCATION FOREGROUND_SERVICE_LOCATION CALL_PHONE
ANSWER_PHONE_CALLS SEND_SMS FOREGROUND_SERVICE_SPECIAL_USE ACCESS_WIFI_STATE CHANGE_WIFI_STATE CHANGE_WIFI_MULTICAST_STATE
BLUETOOTH BLUETOOTH_ADMIN BLUETOOTH_CONNECT NEARBY_WIFI_DEVICES BLUETOOTH_SCAN'''.split()} | {'com.android.alarm.permission.SET_ALARM'}
# Added by libraries (WorkManager, biometric, Firebase, Play services). Ordinary permissions, nothing to declare.
LIBRARY = {'com.android.vending.BILLING', P + 'WAKE_LOCK', P + 'USE_FINGERPRINT', 'com.google.android.c2dm.permission.RECEIVE',
           PKG + '.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION'}
# Never in this edition, with the reason that is printed.
FORBIDDEN = {
    P + 'QUERY_ALL_PACKAGES': 'Play checks only apps visible to Android',
    P + 'REQUEST_INSTALL_PACKAGES': 'Play apps may not install or update apps themselves',
    P + 'UPDATE_PACKAGES_WITHOUT_USER_ACTION': 'Play apps may not update themselves',
    P + 'MANAGE_EXTERNAL_STORAGE': 'All files access is not requested for this edition',
    P + 'READ_SMS': 'Vigil never reads stored texts',
    P + 'ACCESS_BACKGROUND_LOCATION': 'was for the family map, which is not in this edition',
    P + 'FOREGROUND_SERVICE_PHONE_CALL': 'no service uses it',
    'moe.shizuku.manager.permission.API_V23': 'remote control is not in this edition',
}
FGS = {
    '.traffic.TrafficService': 'shortService',
    '.remote.RemoteCaptureService': 'mediaProjection', '.deepfake.CallAudioService': 'microphone',
    '.vpnguard.LocalVpnService': 'specialUse', '.vpnguard.VigilVpnService': 'specialUse',
    '.driving.DriveMonitorService': 'location', '.radar.CellGuardService': 'location', '.radar.TrackerWatchService': 'location',
    '.motion.MotionWatchService': 'specialUse|location',
}
GONE_COMPONENTS = ['.remote.RemoteControlService', '.family.FamilyLocationService', '.antitheft.VigilDeviceAdminReceiver',
                   '.update.UpdateReceiver', '.update.InstallResultReceiver', 'rikka.shizuku.ShizukuProvider', '.voice.VigilListenService']
# Classes that must not be in the shrunk Play file, and texts (server addresses) that must not be in its code.
GONE_CLASSES = ['family.FamilyLocationService', 'family.FamilyLocationStore', 'family.FamilySync', 'family.GeofenceManager',
                'ui.screens.FamilyLocationScreenKt', 'enterprise.OrganizationScreenKt', 'enterprise.CommandBrake', 'enterprise.FleetCommandVerifier',
                'remote.RemoteControlService', 'remote.UnattendedStream', 'antitheft.VigilDeviceAdminReceiver', 'antitheft.DeviceAdmin',
                'update.InstallResultReceiver', 'update.UpdateReceiver', 'parental.SettingsPageRules', 'voice.VigilListenService']
GONE_TEXTS = ['/api/device/location', '/api/device/sync', '/api/device/enroll', '/caregiver/alert', '/caregiver/consent',
              '/parental/share', '/parental/event', '/api/family/drives', '/api/family/crash', '/api/remote/unattended',
              '/geofences', '/locations', 'LOCK_DEVICE', 'WIPE_DEVICE', 'moe.shizuku.privileged.api', 'vigil_private_download',
              'An unrecognized person is using this device']
LEFT_OUT_ROUTES = ['family_location', 'caregiver', 'org', 'updates']

errors, notes = [], []


def full_name(name):
    return PKG + name if name.startswith('.') else name


def merged_from_sources(root):
    """The main manifest with src/play applied: enough of Android's merger for the rules this project uses."""
    main = ET.parse(root / 'app/src/main/AndroidManifest.xml').getroot()
    play = ET.parse(root / 'app/src/play/AndroidManifest.xml').getroot()

    def apply(parent, overlay):
        for o in overlay:
            if o.tag == 'application':
                apply(parent.find('application'), o)
                continue
            same = [n for n in parent if n.tag == o.tag and n.get(A + 'name') == o.get(A + 'name')]
            how, replace = o.get(T + 'node'), (o.get(T + 'replace') or '').split(',')
            if how == 'remove':
                if not same and not (o.get(A + 'name') or '').startswith(('moe.', 'rikka.')):
                    errors.append(f'src/play removes {o.get(A + "name")}, which the main manifest does not have')
                for n in same:
                    parent.remove(n)
            elif how is None and same and replace != ['']:
                for r in replace:
                    same[0].set(A + r.split(':')[1], o.get(A + r.split(':')[1]))
            else:
                parent.append(o)
    apply(main, play)
    return main


def service_types(value):
    # bundletool prints the compiled Android flags, while source XML uses names.
    if not value:
        return set()
    if value.startswith('0x') or value.isdecimal():
        bits = int(value, 16 if value.startswith('0x') else 10)
        names = set()
        for flag, name in ((0x08, 'location'), (0x20, 'mediaProjection'),
                           (0x80, 'microphone'), (0x800, 'shortService'),
                           (0x40000000, 'specialUse')):
            if bits & flag:
                names.add(name)
                bits &= ~flag
        if bits or not names:
            names.add(hex(bits))
        return names
    return set(value.split('|'))


def check_manifest(m, where, docs):
    asked = {}
    for tag in ('uses-permission', 'uses-permission-sdk-23'):
        for n in m.iter(tag):
            asked[n.get(A + 'name')] = n
    for p in sorted(asked):
        if p in FORBIDDEN:
            errors.append(f'{where}: {p} must not be in the Play edition: {FORBIDDEN[p]}')
        elif p not in PERMISSIONS and p not in LIBRARY:
            errors.append(f'{where}: {p} is new. Decide on it, declare it in docs/PLAY-STORE.md, then add it to this script')
        elif p in PERMISSIONS and p.removeprefix(P) not in docs:
            errors.append(f'docs/PLAY-STORE.md does not mention {p}')
    for p in sorted(PERMISSIONS - set(asked)):
        errors.append(f'{where}: {p} is on the list but not asked for any more. Remove it from the docs and from this script')

    app = m.find('application')
    for attr, default in [('debuggable', 'false'), ('testOnly', 'false'), ('allowBackup', 'true'), ('usesCleartextTraffic', 'false')]:
        if app.get(A + attr, default) != 'false':
            errors.append(f'{where}: {attr} must be false')
    if not app.get(A + 'networkSecurityConfig'):
        errors.append(f'{where}: missing network security configuration')
    comps = {}
    for tag in ('activity', 'service', 'receiver', 'provider', 'activity-alias'):
        for n in app.iter(tag):
            comps[full_name(n.get(A + 'name', ''))] = n
    for g in GONE_COMPONENTS:
        if full_name(g) in comps:
            errors.append(f'{where}: {g} must not be in the Play edition')
    fgs = {full_name(k): v for k, v in FGS.items()}
    for name, n in comps.items():
        kind = n.get(A + 'foregroundServiceType')
        # WorkManager's own service is listed by the library and used only for long-running work, which Vigil has none of.
        # Check standalone short services explicitly. Other services can also declare
        # shortService as a fallback when Android refuses their primary type.
        real = service_types(kind)
        if fgs.get(name) != 'shortService':
            real -= {'shortService'}
        if (kind or name in fgs) and name != 'androidx.work.impl.foreground.SystemForegroundService' and (
                name not in fgs or service_types(fgs[name]) != real):
            errors.append(f'{where}: {name} runs as "{kind}", expected {fgs.get(name) or "no foreground type"}')
        if name.startswith(PKG) and kind and name.rsplit('.', 1)[1] not in docs:
            errors.append(f'docs/PLAY-STORE.md does not mention the foreground service {name.rsplit(".", 1)[1]}')
        perm = n.get(A + 'permission')
        if perm == P + 'BIND_DEVICE_ADMIN':
            errors.append(f'{where}: device admin ({name}) must not be in the Play edition')
        if perm == P + 'BIND_ACCESSIBILITY_SERVICE' and name != PKG + '.overlay.VigilAccessibilityService':
            errors.append(f'{where}: a second accessibility service ({name})')
    for name in fgs:
        if name not in comps:
            errors.append(f'{where}: {name} is missing')
    for n in m.iter('meta-data'):
        if (n.get(A + 'name') or '').lower() == 'ismonitoringtool':
            errors.append(f'{where}: isMonitoringTool is only for apps made solely for parents or companies')
    print(f'{where}: {len(asked)} permissions, {len(comps)} components checked')


def section(gradle, name):
    m = re.search(r'\n( *)create\("' + name + r'"\) \{(.*?)\n\1\}', gradle, re.S)
    return m[2] if m else ''


def check_sources(root):
    src = root / 'app/src/main/kotlin/app/vigil/security'
    read = lambda f: (src / f).read_text()
    gradle = (root / 'app/build.gradle.kts').read_text()
    field = lambda text: re.findall(r'"FULL_EDITION", "(\w+)"', text)
    default = gradle.split('buildTypes {')[0]
    if field(default) != ['true'] or field(section(gradle, 'play')) != ['false'] or field(section(gradle, 'galaxy')) != ['true']:
        errors.append('build.gradle.kts: FULL_EDITION must be true by default and for galaxy, false for play')
    if 'const val FULL: Boolean = BuildConfig.FULL_EDITION' not in read('edition/Edition.kt'):
        errors.append('Edition.FULL must stay a compile-time constant, or the left-out code is only hidden')
    if 'proguard-components.pro' in ''.join(l for l in section(gradle, 'play').splitlines() if '//' not in l):
        errors.append('the play build must not use proguard-components.pro: it keeps removed services')

    nav, rules = read('ui/MainActivity.kt'), read('edition/EditionRules.kt')
    for r in LEFT_OUT_ROUTES:
        if not re.search(r'if \(Edition\.FULL\) composable\("' + r + r'"\)', nav):
            errors.append(f'MainActivity: the "{r}" screen must be registered only with if (Edition.FULL)')
        # Compose keeps content blocks in a shared class, so the block itself must test the constant too.
        if not re.search(r'composable\("' + r + r'"\)\s*\{(?: Gated\([\w.]+\) \{)? if \(Edition\.FULL\) ', nav):
            errors.append(f'MainActivity: the content of "{r}" must start with if (Edition.FULL) as well')
        if f'"{r}" to ' not in rules:
            errors.append(f'EditionRules: no destination for an old link to "{r}"')
    for m in re.findall(r'"(\w+)" to (?:ROUTE|"(\w+)")', rules):
        if m[1] and f'composable("{m[1]}")' not in nav:
            errors.append(f'EditionRules: "{m[0]}" leads to "{m[1]}", which is not a screen')
    for f in ('ui/screens/ProtectionCatalog.kt', 'ai/FeatureGuide.kt', 'core/FeatureHealth.kt'):
        lines = read(f).splitlines()
        for i, line in enumerate(lines):
            for r in LEFT_OUT_ROUTES:
                hit = re.search(r'(?: to |tool\(|advanced\()"' + r + '"', line) or re.fullmatch(r'\s*"' + r + '", ".*', line)
                if hit and 'Edition.FULL' not in line and 'Edition.FULL' not in lines[i - 1]:
                    errors.append(f'{f}:{i + 1}: "{r}" is listed without if (Edition.FULL)')

    # Android's job library keeps every worker class, so a worker of a left-out feature must stop on its first line.
    for f, w in [('enterprise/EnterpriseClient.kt', 'SyncWorker'), ('enterprise/EnterpriseClient.kt', 'FamilyLocationWorker'),
                 ('guardian/Guardian.kt', 'FamilyNoticeWorker')]:
        body = read(f).split(f'class {w}(')[1].split('doWork()')[1][:120]
        if '!' not in body or 'Edition.FULL) return Result.success()' not in body.split('\n')[1]:
            errors.append(f'{f}: {w} must return first when !Edition.FULL')
    # Functions through which something about this person could reach another person: each must test the edition itself.
    for f, sig in [('family/Caregiver.kt', 'fun sharesProtection()'), ('parental/ParentalWatch.kt', 'val sharing: Boolean'),
                   ('parental/ParentalWatch.kt', 'private fun send()'), ('guardian/Guardian.kt', 'fun tellFamily('),
                   ('enterprise/EnterpriseClient.kt', 'fun schedule(ctx'), ('enterprise/EnterpriseClient.kt', 'fun syncNow('),
                   ('enterprise/EnterpriseClient.kt', 'fun scheduleFamilyLocation('), ('enterprise/EnterpriseClient.kt', 'fun applyPolicy(')]:
        text = read(f)
        if sig not in text or 'Edition.FULL' not in '\n'.join(text[text.index(sig):].splitlines()[:3]):
            errors.append(f'{f}: "{sig}" must test Edition.FULL')
    for f, needle in [('core/EventLog.kt', 'Caregiver.reportAlert'), ('behavioral/TrustManager.kt', 'sendFamilyAlert() else'), ('driving/DriveMonitor.kt', 'Caregiver.postDrive'),
                      ('overlay/VigilAccessibilityService.kt', 'SettingsGuard.onEvent')]:
        line = next((l for l in read(f).splitlines() if needle in l), '')
        prev = '' if 'if (' in line else 'x'
        if prev or 'Edition.FULL' not in line and f != 'core/EventLog.kt':
            errors.append(f'{f}: {needle} must be behind if (Edition.FULL)')
    if 'Edition.FULL && severity >= Severity.HIGH && kind in CAREGIVER_KINDS' not in read('core/EventLog.kt'):
        errors.append('core/EventLog.kt: Caregiver.reportAlert must be behind Edition.FULL')

    # Nobody in the Play edition is pointed to another place to get the left-out features (Google's monitoring rule).
    page = rules + read('edition/EditionScreen.kt')
    for bad in ('http', 'download', 'getonthejob', 'website'):
        if bad in page.lower():
            errors.append(f'the edition page mentions "{bad}": it must not point to another copy of Vigil')
    galaxy = root / 'app/src/galaxy/AndroidManifest.xml'
    if not galaxy.exists() or 'FamilyLocationService' in galaxy.read_text():
        errors.append('the Galaxy build must have its own manifest rules and keep the family features')
    print(f'sources: {len(LEFT_OUT_ROUTES)} left-out screens and their lists, workers and senders checked')


def check_docs(docs):
    if re.search(r'\banti-?virus\b', docs, re.I) and 'Do not call ShieldLark an antivirus' not in docs:
        errors.append('docs/PLAY-STORE.md calls ShieldLark an antivirus')


def check_mapping(path):
    kept = {}
    with Path(path).open() as mapping:
        for line in mapping:
            if line.startswith((' ', '#')):
                continue
            m = re.match(r'(\S+) -> (\S+):$', line)
            # R8 lists a class it removed after inlining it under this name.
            if m and not m[2].startswith('R8$$REMOVED'):
                kept[m[1]] = m[2]
    if not any(k.startswith(PKG) for k in kept):
        return errors.append(f'{path}: no Vigil classes in it, so it proves nothing')
    for c in GONE_CLASSES:
        # proguard-rules.pro keeps every saved-record class (they carry a $$serializer). Those are plain fields, not the feature.
        left = [k for k in kept if (k == f'{PKG}.{c}' or k.startswith(f'{PKG}.{c}$'))
                and re.sub(r'\$(Companion|\$serializer)$', '', k) + '$$serializer' not in kept]
        if left:
            errors.append(f'shrunk code still holds {left[0]}')
    print(f'mapping: {len(kept)} classes, {len(GONE_CLASSES)} left-out ones looked for')


def check_bundle(path):
    with zipfile.ZipFile(path) as z:
        dex = [n for n in z.namelist() if re.search(r'(^|/)classes\d*\.dex$', n)]
        if not dex:
            return errors.append(f'{path}: no code in it, so it proves nothing')
        native = [n for n in z.namelist() if re.search(r"/lib/(arm64-v8a|x86_64)/[^/]+\.so$", n)]
        for name in native:
            with z.open(name) as lib:
                header = lib.read(64)
                if header[:6] != b"\x7fELF\x02\x01":
                    errors.append(f"{name}: expected little-endian ELF64")
                    continue
                offset, = struct.unpack_from("<Q", header, 32)
                size, count = struct.unpack_from("<HH", header, 54)
                lib.seek(offset)
                segments = [struct.unpack_from("<IIQQQQQQ", lib.read(size)) for _ in range(count)]
                loads = [segment for segment in segments if segment[0] == 1]
                if not loads or any(seg[7] < 16384 or (seg[2] - seg[3]) % 16384 for seg in loads):
                    errors.append(f"{name}: check 16 KB LOAD alignment")
        print(f"ELF alignment checked for {len(native)} 64-bit native libraries")
        blobs = [z.read(n) for n in dex]
    for t in GONE_TEXTS:
        if any(t.encode() in b for b in blobs):
            errors.append(f'code in the bundle still holds "{t}"')
    if not any(b'/api/device/activate' in b for b in blobs):
        errors.append(f'{path}: a text that must be there was not found, so this check can\'t be trusted')
    print(f'bundle: {len(dex)} code files, {len(GONE_TEXTS)} left-out texts looked for')


def newest(root, patterns):
    hits = [p for pat in patterns for p in (root / 'app/build').glob(pat)]
    return max(hits, key=lambda p: p.stat().st_mtime) if hits else None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--root', default=Path(__file__).resolve().parents[1], type=Path)
    ap.add_argument('--built', action='store_true')
    for a in ('--manifest', '--mapping', '--bundle'):
        ap.add_argument(a)
    o = ap.parse_args()
    docs = (o.root / 'docs/PLAY-STORE.md').read_text()
    policy = ET.parse(o.root / "app/src/play/res/xml/network_security_config.xml")
    if policy.find("base-config").get("cleartextTrafficPermitted") != "false" or policy.findall(".//*[@cleartextTrafficPermitted='true']"):
        errors.append("Play network policy allows unencrypted traffic")
    check_sources(o.root)
    check_docs(docs)
    check_manifest(merged_from_sources(o.root), 'manifest from sources', docs)
    if o.built:
        o.manifest = o.manifest or newest(o.root, ['intermediates/merged_manifest/play/**/AndroidManifest.xml', 'intermediates/merged_manifests/play/**/AndroidManifest.xml'])
        o.mapping = o.mapping or newest(o.root, ['outputs/mapping/play/mapping.txt'])
        o.bundle = o.bundle or newest(o.root, ['outputs/bundle/play/*.aab', 'outputs/apk/play/*.apk'])
        for what in ('manifest', 'mapping', 'bundle'):
            if not getattr(o, what):
                errors.append(f'--built: no {what} found under app/build. Run ./gradlew :app:bundlePlay first')
    if o.manifest:
        check_manifest(ET.parse(o.manifest).getroot(), 'built manifest', docs)
    if o.mapping:
        check_mapping(o.mapping)
    if o.bundle:
        check_bundle(o.bundle)
    if not (o.manifest and o.mapping and o.bundle):
        notes.append('Not checked: the built file itself. Run with --built after ./gradlew :app:bundlePlay.')
    for n in notes:
        print(n)
    if errors:
        print(f'\n{len(errors)} problem(s):')
        for e in errors:
            print('- ' + e)
        sys.exit(1)
    print('Play edition: no problems found.')


if __name__ == '__main__':
    main()

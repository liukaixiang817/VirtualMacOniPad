#!/usr/bin/env python3
"""Package the accepted Beta 11 snapshot without rebuilding its frontend.

Inputs are hash-pinned release/accepted binaries, never a VM disk or identity.
The sparse runtime overlay must complete the manifest against the Beta 10 base.
Only Info.plist version fields and the frontend's resource signature change.
"""
import argparse
import hashlib
import importlib.util
import json
import plistlib
import re
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = 'd9d828ff6e1352381c7a4857237eee2a16eaab47730c7d1c38cc643d0fd4e639'
ACCEPTED_APP = '559351c5ea5b5d267ad92c7c85f6dab7e96ed4a3eb3c3e509cb9186c585b709c'
MANIFEST = 'b04de82cc7399eb8479b6118479f720cfd923f9c875e4c48353bec1ac0a2d805'
WIFI = '9a7efe00869a99c98e26e23c2376c1ed01325fb0ac5b516840cdedd5eae53fc1'
OLD_WIFI = '627be68986d7ef28f63263d63c2fc56ea8676746522472e0b6d1e905e1501165'
APP = 'var/jb/Applications/VirtualMacIndependent27.app'
RUNTIME = 'private/var/mobile/Library/VirtualMacIndependent27Runtime-v1'
METADATA = 'var/jb/usr/share/virtualmac-independent27'
WIFI_PATH = 'var/jb/usr/local/libexec/virtualmac-owned-wifi-v1'
VERSION = '1011'
RELEASE = '2.0.0beta11'
EPOCH = 1796817600


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(*arguments):
    return subprocess.check_output([str(a) for a in arguments])


def cdhash(path):
    output = subprocess.run(['codesign', '-dvvv', str(path)], capture_output=True, check=True).stderr
    return re.search(rb'^CDHash=([a-f0-9]{40})$', output, re.M)[1].decode()


def entitlements(path):
    return plistlib.loads(run('codesign', '-d', '--entitlements', ':-', path))


def sections(path):
    """Compare every original Mach-O section, excluding only its signature."""
    data = path.read_bytes()
    assert data[:4] == b'\xcf\xfa\xed\xfe'
    count, = struct.unpack_from('<I', data, 16)
    offset = 32
    result = []
    for _ in range(count):
        command, size = struct.unpack_from('<II', data, offset)
        if command == 0x19:
            nsects, = struct.unpack_from('<I', data, offset + 64)
            for i in range(nsects):
                s = offset + 72 + 80 * i
                name, segment = struct.unpack_from('<16s16s', data, s)
                length, start = struct.unpack_from('<QI', data, s + 40)
                flags, = struct.unpack_from('<I', data, s + 64)
                # Zero-fill sections occupy no file bytes.
                content = b'' if flags & 0xff in (1, 12, 18) else data[start:start + length]
                result.append((segment, name, length, hashlib.sha256(content).hexdigest()))
        offset += size
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('base-deb', 'accepted-app', 'runtime-overlay', 'wifi', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    assert sha(args.base_deb) == BASE, 'Beta 10 base differs'
    assert sha(args.accepted_app / 'VirtualMacIndependent27') == ACCEPTED_APP
    assert sha(args.wifi) == WIFI
    manifest_path = args.runtime_overlay / 'VM27IndependentRuntimeManifestV1.plist'
    assert sha(manifest_path) == MANIFEST
    manifest = plistlib.loads(manifest_path.read_bytes())
    assert len(manifest['files']) == 162
    info = plistlib.loads((args.accepted_app / 'Info.plist').read_bytes())
    assert (info['CFBundleIdentifier'], info['CFBundleVersion']) == ('com.mac.virtual.independent27', '1010')
    args.output.mkdir(parents=True, exist_ok=True)
    result = args.output / f'VirtualMac_{RELEASE}_{VERSION}.deb'
    assert not result.exists(), 'Refusing to overwrite an existing package'
    spec = importlib.util.spec_from_file_location('prior', HERE / 'package-independent27-radio100.py')
    prior = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior)
    prior.EPOCH = EPOCH
    with tempfile.TemporaryDirectory(prefix='vm27-beta11-package-') as temporary:
        work = Path(temporary)
        stage = work / 'stage'
        run('dpkg-deb', '--raw-extract', args.base_deb, stage)
        controls = stage / 'DEBIAN'
        meta = stage / METADATA
        oldpins = {name: digest for digest, name in (line.split(None, 1) for line in (meta / 'files.sha256').read_text().splitlines())}
        oldtrust = [line.split(None, 2) for line in (meta / 'trustcache-v2.txt').read_text().splitlines()]
        for name, digest in oldpins.items():
            assert sha(stage / name[1:]) == digest, name
        app = stage / APP
        shutil.rmtree(app)
        shutil.copytree(args.accepted_app, app, symlinks=True)
        assert not (app / 'Frameworks').exists(), 'Diagnostic modules must not ship'
        original_sections = sections(app / 'VirtualMacIndependent27')
        original_entitlements = entitlements(app)
        info['CFBundleVersion'] = VERSION
        info['CFBundleShortVersionString'] = RELEASE
        (app / 'Info.plist').write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        entitlement_path = work / 'app-entitlements.plist'
        entitlement_path.write_bytes(plistlib.dumps(original_entitlements))
        run('codesign', '--force', '--sign', '-', '--entitlements', entitlement_path,
            '--generate-entitlement-der', app)
        assert sections(app / 'VirtualMacIndependent27') == original_sections
        assert entitlements(app) == original_entitlements
        runtime = stage / RUNTIME
        for row in manifest['files']:
            relative = Path(row['path'])
            assert not relative.is_absolute() and '..' not in relative.parts
            assert not any(x in relative.parts for x in ('display-session-v1', 'Disk.img', 'AuxiliaryStorage', 'HardwareModel', 'MachineIdentifier'))
            source = args.runtime_overlay / relative
            destination = runtime / relative
            if source.exists():
                assert source.is_file() and not source.is_symlink()
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, destination)
            assert sha(destination) == row['sha256'] and destination.stat().st_size == row['bytes'], str(relative)
            if row['kind'] == 'mach-o':
                assert cdhash(destination) == row['cdhash'], str(relative)
        shutil.copy2(manifest_path, runtime / manifest_path.name)
        shutil.copy2(args.wifi, stage / WIFI_PATH)
        (stage / WIFI_PATH).chmod(0o755)
        for name in ('preinst', 'postinst', 'prerm', 'postrm'):
            script = controls / name
            if script.exists():
                text = script.read_text().replace('1010', VERSION).replace('beta10', 'beta11').replace(OLD_WIFI, WIFI)
                # Correct the inherited log label while retaining all lifecycle guards.
                text = text.replace('[VirtualMac beta9]', '[VirtualMac beta11]')
                script.write_text(text)
                run('/bin/sh', '-n', script)
        body = (controls / 'control').read_text().replace('2.0.0beta10', RELEASE).replace('Version: 1010\n', f'Version: {VERSION}\n')
        files = sorted(p for p in stage.rglob('*') if p.is_file() and not p.is_symlink()
                       and controls not in p.parents and not (p.parent == meta and p.name in ('files.sha256', 'trustcache-v2.txt', 'trustcache.txt', 'symlinks.tsv')))
        pins = {'/' + str(p.relative_to(stage)): sha(p) for p in files}
        allowed = ('/' + APP + '/', '/' + RUNTIME + '/', '/' + WIFI_PATH)
        for name, digest in oldpins.items():
            if not name.startswith(allowed):
                assert pins[name] == digest, 'Unexpected payload change: ' + name
        (meta / 'files.sha256').write_text(''.join(d + '  ' + n + '\n' for n, d in sorted(pins.items())))
        trust = [(oldcd if pins[name] == digest else cdhash(stage / name[1:]), pins[name], name)
                 for oldcd, digest, name in oldtrust]
        assert len({r[2] for r in trust}) == len(trust)
        (meta / 'trustcache-v2.txt').write_text(''.join(' '.join(row) + '\n' for row in trust))
        (meta / 'trustcache.txt').write_text(''.join(c + ' ' + n + '\n' for c, d, n in trust))
        body = re.sub(r'Installed-Size: \d+', f'Installed-Size: {(sum(p.stat().st_size for p in files) + 1023) // 1024}', body)
        (controls / 'control').write_text(body)
        run('codesign', '--verify', '--deep', '--strict', app)
        paths = sorted(p for p in stage.rglob('*') if controls not in (p, *p.parents)
                       and str(p.relative_to(stage)) not in ('var/root', 'var/root/VirtualMac', 'var/root/VirtualMac/install'))
        out = work / result.name
        prior.load_helper('build-virtualmac2-deb.py').write_deb(out,
            prior.archive(controls, sorted(controls.iterdir())), prior.archive(stage, paths), EPOCH)
        extracted = work / 'verify'
        run('dpkg-deb', '--raw-extract', out, extracted)
        for name, digest in pins.items():
            assert sha(extracted / name[1:]) == digest, name
        for expected, digest, name in trust:
            assert cdhash(extracted / name[1:]) == expected, name
        run('codesign', '--verify', '--deep', '--strict', extracted / APP)
        shutil.copyfile(out, result)
        verification = dict(filesVerified=len(pins), trustBindingsVerified=len(trust),
            runtimeEntriesVerified=len(manifest['files']), controlShellSyntaxPassed=True,
            signaturesVerified=True, originalFrontendSectionsPreserved=True,
            originalFrontendEntitlementsPreserved=True, originalMontereyAndRestoreHelpersPreserved=True,
            radioBrokerAndAudioEndpointPreserved=True, liveDisplaySessionsIncluded=False,
            vmDisksIncluded=False, credentialsIncluded=False)
        package = dict(package='com.mac.virtual.independent27', version=VERSION, release=RELEASE,
            filename=result.name, sha256=sha(result), bytes=result.stat().st_size,
            appExecutableSHA256=sha(app / 'VirtualMacIndependent27'), appCDHash=cdhash(app),
            runtimeManifestSHA256=MANIFEST, baseDebSHA256=BASE,
            acceptedFrontendInputSHA256=ACCEPTED_APP, radioWifiSHA256=WIFI, files=pins)
        (args.output / 'package-manifest.json').write_text(json.dumps(package, indent=2) + '\n')
        (args.output / 'package-verification.json').write_text(json.dumps(verification, indent=2) + '\n')
        print(json.dumps({k: v for k, v in package.items() if k != 'files'}))
        print(json.dumps(verification))


if __name__ == '__main__':
    main()

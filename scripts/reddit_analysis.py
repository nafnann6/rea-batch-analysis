"""Finite APK/XAPK inspection; all recovered content stays in encrypted results."""
import hashlib
import json
import pathlib
import re
import zipfile
import subprocess
import sys

PATTERN = re.compile(rb'client[_-]?id|client[_-]?secret|redirect[_-]?uri|code[_-]?challenge|code[_-]?verifier|oauth|authorize|access[_-]?token|refresh[_-]?token|pkce|S256|scope|device[_-]?id|android[_-]?id|reddit://|https?://[^\s]*reddit', re.I)
ALLOWED = {'inspect-android-class', 'inspect-android-method', 'search-android-classes'}


def analyze(pack, out, ext, run):
    archives = sorted(pack.glob('*.xapk')) + sorted(pack.glob('*.apk'))
    if len(archives) != 1:
        raise ValueError('Expected exactly one package archive')
    source = archives[0]
    dest = ext / 'reddit-official'
    dest.mkdir(exist_ok=True)
    inventory = []
    apks = []
    if source.suffix == '.xapk':
        with zipfile.ZipFile(source) as z:
            for index, member in enumerate(z.infolist()):
                inventory.append({'member': member.filename, 'size': member.file_size, 'crc': member.CRC})
                if member.filename.endswith('.apk'):
                    target = dest / f'package-{index:03d}.apk'
                    target.write_bytes(z.read(member))
                    apks.append((member.filename, target))
                elif pathlib.PurePosixPath(member.filename).name == 'manifest.json':
                    (out / 'reddit-xapk-manifest.json').write_bytes(z.read(member))
    else:
        apks = [(source.name, source)]
    if not apks:
        raise ValueError('Archive contains no APKs')
    (out / 'reddit-container-members.json').write_text(json.dumps(inventory, indent=2))
    records, hits, code_apks = [], [], []
    for index, (name, apk) in enumerate(apks):
        record = {'member': name, 'local_name': apk.name, 'sha256': hashlib.sha256(apk.read_bytes()).hexdigest(), 'size': apk.stat().st_size}
        with zipfile.ZipFile(apk) as z:
            record['zip_members'] = z.namelist()
            if 'classes.dex' in z.namelist():
                code_apks.append(apk)
            for member in z.infolist():
                if member.is_dir() or not member.filename.endswith(('.dex', '.so', '.xml', '.json', '.properties', '.txt')):
                    continue
                data = z.read(member)
                matches = []
                count = 0
                for match in re.finditer(rb'[\x20-\x7e]{4,}', data):
                    if PATTERN.search(match.group()):
                        count += 1
                        if len(matches) < 2000:
                            matches.append({'offset': match.start(), 'text': match.group()[:4096].decode('ascii'), 'length': len(match.group())})
                if count:
                    hits.append({'apk': name, 'member': member.filename, 'sha256': hashlib.sha256(data).hexdigest(), 'matched_strings': count, 'hits': matches, 'truncated': count > len(matches)})
        records.append(record)
        run(f'reddit-signature-{index:03d}', ['inspect-apk-signature', apk, '--detail', 'complete'])
    (out / 'reddit-apk-inventory.json').write_text(json.dumps(records, indent=2))
    (out / 'reddit-auth-strings.json').write_text(json.dumps(hits, indent=2))
    if len(code_apks) != 1:
        raise ValueError('Need explicit selection for multiple code APKs')
    base = code_apks[0]
    subprocess.run([sys.executable, 'scripts/android-resource-strings.py', str(base), str(out/'reddit-resource-strings.json')], check=True)
    subprocess.run([sys.executable, 'scripts/android-resource-values.py', str(base), str(out/'reddit-resource-strings.json'), str(out/'reddit-resource-values.json')], check=True)
    subprocess.run([sys.executable, 'scripts/dex-auth-candidates.py', str(base), str(out/'reddit-dex-candidates.json'), str(out/'reddit-resource-values.json')], check=True)
    subprocess.run([sys.executable, 'scripts/dex-auth-annotations.py', str(base), str(out/'reddit-auth-annotations.json')], check=True)
    run('reddit-package', ['inspect-android-package', base, '--detail', 'complete'])
    plan_file = pack / 'investigation.json'
    if plan_file.exists():
        plan = json.loads(plan_file.read_text())
        if not isinstance(plan, list) or len(plan) > 40:
            raise ValueError('Invalid investigation plan')
        for index, item in enumerate(plan):
            tool, args = item['tool'], item['args']
            if tool not in ALLOWED or not isinstance(args, list) or not all(isinstance(a, str) for a in args):
                raise ValueError('Unsupported investigation operation')
            if any(a.startswith('--') and a not in {'--detail', '--overload-index', '--limit', '--offset'} for a in args):
                raise ValueError('Unsupported investigation option')
            run(f'reddit-followup-{index:03d}', [tool, base, *args])
        (out / 'reddit-investigation-plan.json').write_text(json.dumps(plan, indent=2))
    else:
        for index, term in enumerate(['OAuth', 'Oauth', 'oauth', 'Login', 'Token', 'PKCE', 'AuthConfig', 'DeepLink']):
            run(f'reddit-class-search-{index:03d}', ['search-android-classes', base, term, '--limit', '100'])

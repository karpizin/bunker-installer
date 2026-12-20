#!/usr/bin/env python3
"""Inventory exact Ubuntu DEBs in the AMD carrier for the public notices."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tarfile
import tempfile
from urllib.parse import quote


def require(ok, message):
    if not ok:
        raise ValueError(message)


def inspect(archive_path, expected_sha, output):
    os.umask(0o077)
    digest = hashlib.sha256()
    with archive_path.open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            digest.update(block)
    require(digest.hexdigest() == expected_sha, 'host archive differs from signed pin')
    output.mkdir(mode=0o700)
    notices = output / 'copyright'
    notices.mkdir(mode=0o700)
    rows = []
    with tarfile.open(archive_path, 'r:') as archive, tempfile.TemporaryDirectory(dir=output) as temp:
        table = archive.extractfile('host-packages/packages.tsv').read().decode('ascii')
        for line in table.splitlines():
            name, version, arch, pin, size, leaf = line.split('\t')
            require(re.fullmatch(r'[a-z0-9][a-z0-9+.-]*', name) and Path(leaf).name == leaf and leaf.endswith('.deb'), 'unexpected package name')
            entry = archive.getmember('host-packages/debs/' + leaf)
            require(entry.isfile() and entry.size == int(size), 'unexpected package size')
            raw = archive.extractfile(entry).read()
            require(hashlib.sha256(raw).hexdigest() == pin, 'package differs from signed inventory')
            deb = Path(temp) / leaf
            deb.write_bytes(raw)
            fields = subprocess.check_output(['dpkg-deb', '--field', str(deb)], text=True)
            control = dict(re.findall(r'^([A-Za-z][A-Za-z-]*): (.*)$', fields, re.MULTILINE))
            require((control['Package'], control['Version'], control['Architecture']) == (name, version, arch), 'package control mismatch')
            source = re.fullmatch(r'([a-z0-9][a-z0-9+.-]*)(?: \(([^()]+)\))?', control.get('Source', name))
            require(source is not None, 'invalid source package record')
            source_name, source_version = source.group(1), source.group(2) or version
            row = {'package': name, 'version': version, 'architecture': arch, 'sha256': pin,
                   'size_bytes': int(size), 'source_package': source_name, 'source_version': source_version,
                   'source_reference': 'https://launchpad.net/ubuntu/+source/' + quote(source_name) + '/' + quote(source_version, safe=''),
                   'copyright': []}
            with subprocess.Popen(['dpkg-deb', '--fsys-tarfile', str(deb)], stdout=subprocess.PIPE) as proc:
                with tarfile.open(fileobj=proc.stdout, mode='r|') as data:
                    for member in data:
                        if member.issym() and re.fullmatch(r'(?:\./)?usr/share/doc/[^/]+', member.name):
                            row['copyright'].append({'path': member.name, 'doc_directory_link': member.linkname})
                            continue
                        if not re.fullmatch(r'(?:\./)?usr/share/doc/[^/]+/copyright', member.name):
                            continue
                        if member.isfile():
                            require(member.size <= 8 << 20, 'oversize copyright notice')
                            content = data.extractfile(member).read()
                            hash_value = hashlib.sha256(content).hexdigest()
                            dest = notices / (hash_value + '.txt')
                            if not dest.exists():
                                dest.write_bytes(content)
                            row['copyright'].append({'path': member.name, 'file': 'copyright/' + dest.name, 'sha256': hash_value})
                        elif member.issym() or member.islnk():
                            row['copyright'].append({'path': member.name, 'link': member.linkname})
                require(proc.wait() == 0, 'dpkg package inspection failed')
            deb.unlink()
            rows.append(row)
    report = {'schema': 'bunker.amd-host-source-inventory/v1', 'host_archive_sha256': expected_sha,
              'packages': rows, 'note': 'Source references identify exact versions; source availability and redistribution obligations require review.'}
    (output / 'host-source-inventory.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
    print(json.dumps({'packages': len(rows), 'sources': len({(r['source_package'], r['source_version']) for r in rows}),
                      'copyright_files': len(list(notices.iterdir())), 'packages_without_notice_file': sum(not r['copyright'] for r in rows)}))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--archive', type=Path, required=True)
    parser.add_argument('--sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    inspect(args.archive, args.sha256, args.output)

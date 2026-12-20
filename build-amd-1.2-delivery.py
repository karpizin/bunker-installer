#!/usr/bin/env python3
"""Describe the exact AMD RC19 carrier and reuse signed Apple delivery parts."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import tarfile


HERE = Path(__file__).resolve().parent
I = runpy.run_path(str(HERE / 'install-amd-rc19.py'))
T = I['TRUST']
KIT_SHA = 'd507ecfe211f4840ed971331c624d5a30220c610b5192ab45da0dc36b0449f55'
RELEASE = 'v1.2-amd'
SCHEMA = 'bunker.amd395-public-delivery/v1'
MODEL = 'gemma-4-e4b-it-q6-k'
OWNER = frozenset({'n8n-engine', *(r for r in I['PROTOCOLIST_MODEL_FILES'] if r.startswith('protocolist-diarization-'))})
N8N_CHILD = '216e418c7a06b00b58d111e2f12dcb71b4b1c482f19b4de1ea6bfddadd367f3a'
HF_REVISION = '3533c8cf8e369892e6b79ff1bf80f7b0286a54ee'
PART_BYTES = 1 << 30


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def read(path):
    return json.loads(path.read_bytes(), object_pairs_hook=T['unique'])


def apple_reuse(kit, apple):
    envelope = T['signed_json'](apple / 'macos-media-transport.json', apple / 'macos-media-transport.sig',
                                apple / I['KEY'], trusted_key=I['PRODUCT_KEY'])
    T['validate'](envelope)
    by_digest = {(row['sha256'], row['size_bytes']): row for row in envelope['files'].values()}
    matches = {}
    for role, pin in kit['assets'].items():
        value = by_digest.get((pin['sha256'], pin['size_bytes']))
        if value is not None and role not in OWNER:
            matches[role] = value['parts']
    return matches


def n8n_recipe(media, kit):
    pin = kit['assets']['n8n-engine']
    with tarfile.open(media / pin['path'], 'r:') as src:
        members = src.getmembers()
        assert all(m.isfile() and m.uid == m.gid == m.mtime == 0 and m.mode == 0o644 for m in members)
        names = [m.name for m in members]
        assert names[:2] == ['index.json', 'oci-layout'] and names[2:] == sorted(names[2:])
        metadata = {name: src.extractfile(name).read().decode('ascii') for name in names[:2]}
        manifest = json.load(src.extractfile('blobs/sha256/' + N8N_CHILD))
        blobs = {manifest['config']['digest'][7:]: manifest['config']['size'], N8N_CHILD: len(src.extractfile('blobs/sha256/' + N8N_CHILD).read())}
        blobs.update({row['digest'][7:]: row['size'] for row in manifest['layers']})
        assert names[2:] == ['blobs/sha256/' + d for d in sorted(blobs)]
        assert all(src.getmember('blobs/sha256/' + d).size == n for d, n in blobs.items())
    return {'method': 'docker-hub-oci-ustar', 'child': N8N_CHILD, 'metadata': metadata, 'blobs': blobs}


def describe(media, reused):
    kit, _ = I['read_trust'](media, KIT_SHA)
    assert set(reused) <= set(kit['assets']) - OWNER
    result = {}
    for role, pin in kit['assets'].items():
        if role in reused or role in OWNER:
            I['verify_asset'](media, pin)
            continue
        row = T['describe'](media / pin['path'], pin['path'], {k: pin[k] for k in ('sha256', 'size_bytes')}, part_bytes=PART_BYTES)
        for part in row['parts']:
            part['name'] = part['name'].replace('bunker-1.2.0-mac-', 'bunker-1.2.0-amd-', 1)
        result[role] = row['parts']
    inline = (media / kit['assets']['protocolist-diarization-metadata']['path']).read_bytes()
    assert len(inline) == kit['assets']['protocolist-diarization-metadata']['size_bytes']
    assert read(media / kit['assets']['protocolist-diarization-metadata']['path'])['revision'] == HF_REVISION
    return {'kit_sha256': KIT_SHA, 'verified_assets': len(kit['assets']), 'new_parts': result,
            'owner_n8n': n8n_recipe(media, kit), 'owner_metadata': inline.decode('utf-8')}


def assemble(kit, apple, description):
    assert description['kit_sha256'] == KIT_SHA and description['verified_assets'] == 72
    reused = apple_reuse(kit, apple)
    assert set(description['new_parts']) == set(kit['assets']) - set(reused) - OWNER
    files = {}
    for role, pin in kit['assets'].items():
        row = dict(pin)
        if role in OWNER:
            if role == 'n8n-engine':
                row['owner'] = description['owner_n8n']
            elif role == 'protocolist-diarization-metadata':
                raw = description['owner_metadata'].encode()
                assert sha(raw) == pin['sha256'] and len(raw) == pin['size_bytes']
                row['owner'] = {'method': 'inline-metadata', 'data': description['owner_metadata']}
            else:
                relative = I['PROTOCOLIST_MODEL_FILES'][role].removeprefix('pyannote/speaker-diarization-community-1/')
                row['owner'] = {'method': 'huggingface-pinned', 'revision': HF_REVISION, 'path': relative}
        else:
            row['parts'] = reused[role] if role in reused else description['new_parts'][role]
            assert sum(p['size_bytes'] for p in row['parts']) == pin['size_bytes']
        files[role] = row
    return {'schema': SCHEMA, 'release': RELEASE, 'target': 'linux/amd64', 'kit_sha256': KIT_SHA, 'files': files}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('reuse', 'describe', 'assemble'))
    parser.add_argument('--media', type=Path, required=True)
    parser.add_argument('--apple', type=Path)
    parser.add_argument('--input', type=Path)
    args = parser.parse_args()
    kit, _ = I['read_trust'](args.media, KIT_SHA)
    if args.action == 'reuse':
        result = apple_reuse(kit, args.apple)
    elif args.action == 'describe':
        result = describe(args.media, read(args.input))
    else:
        result = assemble(kit, args.apple, read(args.input))
    print(T['canonical'](result).decode(), end='')


if __name__ == '__main__':
    main()

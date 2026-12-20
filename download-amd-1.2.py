#!/usr/bin/env python3
"""Download the signed offline AMD 1.2 kit, with the Apple range/resume transport."""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import fcntl
import getpass
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import stat
import sys
import tarfile
import tempfile
import threading
from urllib.parse import quote, urlencode
from urllib.request import Request, build_opener


HERE = Path(__file__).resolve().parent
I = runpy.run_path(str(HERE / 'install-amd-rc19.py'))
P = runpy.run_path(str(HERE / 'amd-part-transport.py'))
U = runpy.run_path(str(HERE / 'amd-ubuntu-base.py'))
T, require = I['TRUST'], I['require']
BASE = 'https://download.aigrid.cc/v1.2.0'
RELEASE = 'amd-1.2-release.json'
SIGNATURE = 'amd-1.2-release.sig'
KIT_SHA = 'd507ecfe211f4840ed971331c624d5a30220c610b5192ab45da0dc36b0449f55'
RELEASE_SHA = '418d06ef9aa7e11098730db1a0788f8855c48fea1701a57fe67637de53e5d697'
N8N_CHILD = '216e418c7a06b00b58d111e2f12dcb71b4b1c482f19b4de1ea6bfddadd367f3a'
HF_REVISION = '3533c8cf8e369892e6b79ff1bf80f7b0286a54ee'
HF_BASE = 'https://huggingface.co/pyannote/speaker-diarization-community-1/resolve/'
REGISTRY = 'https://registry-1.docker.io/v2/n8nio/n8n'
OWNER = frozenset({'n8n-engine', 'embeddings', *(r for r in I['PROTOCOLIST_MODEL_FILES'] if r.startswith('protocolist-diarization-'))})
public_parts = U['public_parts']
PART = re.compile(r'bunker-1\.2\.0-(?:amd|mac)-[0-9a-f]{64}\.part[0-9]{4}')
LIMITS = {RELEASE: 4 << 20, SIGNATURE: 8192, **I['TRUST_FILES']}


def private_dir(path):
    path = path.absolute()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(path.resolve(strict=True) == path and path.stat().st_uid == os.geteuid()
            and stat.S_IMODE(path.stat().st_mode) == 0o700, 'expected a private owned directory (mode 0700)')
    return path


def valid_base(base):
    require(re.fullmatch(r'https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9_.-]+)*', base), 'HTTPS base required')
    require(not any(piece in ('.', '..') for piece in base.split('/')), 'unsafe base path')
    return base


def validate_delivery(value, kit):
    require(type(value) is dict and set(value) == {'schema', 'release', 'target', 'kit_sha256', 'files'}, 'invalid AMD delivery envelope')
    require((value['schema'], value['release'], value['target'], value['kit_sha256']) ==
            ('bunker.amd395-public-delivery/v1', 'v1.2-amd', 'linux/amd64', KIT_SHA), 'wrong signed AMD delivery')
    files = value['files']
    require(type(files) is dict and set(files) == set(kit['assets']), 'delivery does not cover the signed kit')
    seen = {}
    for role, pin in kit['assets'].items():
        row = files[role]
        require(type(row) is dict and set(row) == set(pin) | ({'owner'} if role in OWNER else {'parts'})
                and all(row[k] == v for k, v in pin.items()), 'delivery asset differs from signed kit: '+role)
        if role not in OWNER:
            require(type(row['parts']) is list and row['parts'], 'missing signed parts')
            total = 0
            names = set()
            for part in row['parts']:
                require(type(part) is dict and set(part) == {'name', 'sha256', 'size_bytes'} and type(part['name']) is str
                        and PART.fullmatch(part['name']) and type(part['sha256']) is str and I['HASH'].fullmatch(part['sha256'])
                        and type(part['size_bytes']) is int and 0 < part['size_bytes'] <= 1 << 30, 'invalid signed part')
                require(part['name'] not in names and seen.get(part['name'], part) == part, 'duplicate or conflicting part')
                names.add(part['name'])
                seen[part['name']] = part
                total += part['size_bytes']
            require(total == pin['size_bytes'], 'parts do not sum to signed size')
        else:
            owner = row['owner']
            require(type(owner) is dict, 'invalid owner acquisition')
            if role == 'embeddings':
                require(owner == U['RECIPE'] and owner['fragment']['size_bytes']+sum(r['size_bytes'] for r in owner['layers'])==pin['size_bytes'],
                        'invalid signed Ubuntu base reconstruction recipe')
                part=owner['fragment']
                require(seen.get(part['name'],part)==part,'conflicting Ubuntu fragment')
                seen[part['name']]=part
            elif role == 'n8n-engine':
                require(set(owner) == {'method', 'child', 'metadata', 'blobs'} and owner['method'] == 'docker-hub-oci-ustar'
                        and owner['child'] == N8N_CHILD and type(owner['metadata']) is dict
                        and set(owner['metadata']) == {'index.json', 'oci-layout'}
                        and all(type(v) is str and len(v) < 4096 for v in owner['metadata'].values())
                        and type(owner['blobs']) is dict and N8N_CHILD in owner['blobs']
                        and len(owner['blobs']) <= 64 and all(I['HASH'].fullmatch(k) and type(v) is int and 0 < v <= pin['size_bytes']
                                                              for k,v in owner['blobs'].items()), 'invalid n8n acquisition recipe')
                index = json.loads(owner['metadata']['index.json'], object_pairs_hook=T['unique'])
                require(index['manifests'] == [{'digest': 'sha256:'+N8N_CHILD, 'size': owner['blobs'][N8N_CHILD],
                                               'mediaType':'application/vnd.oci.image.manifest.v1+json',
                                               'platform':{'os':'linux','architecture':'amd64'}}], 'wrong n8n OCI index')
                require(json.loads(owner['metadata']['oci-layout']) == {'imageLayoutVersion':'1.0.0'}, 'wrong n8n layout')
            elif role == 'protocolist-diarization-metadata':
                require(set(owner) == {'method','data'} and owner['method'] == 'inline-metadata' and type(owner['data']) is str,
                        'invalid diarization metadata')
                raw = owner['data'].encode()
                require(len(raw) == pin['size_bytes'] and hashlib.sha256(raw).hexdigest() == pin['sha256'], 'wrong diarization metadata bytes')
            else:
                relative = I['PROTOCOLIST_MODEL_FILES'][role].removeprefix('pyannote/speaker-diarization-community-1/')
                require(owner == {'method':'huggingface-pinned','revision':HF_REVISION,'path':relative}, 'wrong gated model source')
    return value


def authenticate(directory):
    kit, _ = I['read_trust'](directory, KIT_SHA)
    value = T['signed_json'](directory / RELEASE, directory / SIGNATURE, directory / I['KEY'], trusted_key=I['PRODUCT_KEY'])
    require(hashlib.sha256((directory / RELEASE).read_bytes()).hexdigest() == RELEASE_SHA, 'unexpected signed release index')
    return kit, validate_delivery(value, kit)


def controls(directory, base):
    if all((directory / name).is_file() for name in LIMITS):
        return authenticate(directory)
    with tempfile.TemporaryDirectory(prefix='bunker-amd-controls-') as tmp:
        temp = Path(tmp).resolve()
        opener = build_opener(P['SecureRedirect']())
        for name, limit in LIMITS.items():
            with P['open_response'](opener, Request(f'{base}/{name}', headers={'Accept-Encoding':'identity'})) as response:
                require(response.status == 200 and response.headers.get('Content-Encoding','identity') == 'identity', 'control response refused')
                raw = response.read(limit+1)
            require(0 < len(raw) <= limit, 'control exceeds signed metadata limit')
            (temp/name).write_bytes(raw)
        result = authenticate(temp)
        for name in LIMITS:
            raw = (temp/name).read_bytes()
            target = directory/name
            if os.path.lexists(target):
                require(T['own_file'](target).read_bytes() == raw, 'existing signed control differs')
            else:
                with target.open('xb') as out:
                    out.write(raw)
        return result


def download_parts(directory, parts, jobs, *, base='', sources=None):
    if not parts:
        return
    progress = P['Progress'](parts, directory)
    progress.update(force=True)
    stop = threading.Event()
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        tasks = []
        for part in parts:
            options = sources[part['name']] if sources else {}
            tasks.append(pool.submit(P['fetch_part'], directory, base, part, progress, stop, **options))
        try:
            for task in as_completed(tasks):
                task.result()
        except BaseException:
            stop.set()
            raise
    progress.update(force=True)


def private_target(root, relative):
    target = root / T['path_name'](relative)
    current = root
    for piece in target.relative_to(root).parts[:-1]:
        current = private_dir(current / piece)
    require(not target.is_symlink() and (not target.exists() or target.resolve() == target), 'unsafe destination file')
    return target


def seal_file(target, pin, generate):
    if os.path.lexists(target):
        P['check_file'](target, pin)
        return
    parent = target.parent
    # Keep an actual partial result on write failure; never expose it as verified.
    partial = parent / ('.' + target.name + '.assemble-partial')
    require(not os.path.lexists(partial), 'previous assembly failure; retain partial output for review')
    with partial.open('xb') as out:
        generate(out)
        out.flush()
        os.fsync(out.fileno())
    P['check_file'](partial, pin)
    require(not os.path.lexists(target), 'destination appeared during assembly')
    partial.rename(target)


def copy_parts(parts, cache, out):
    for part in parts:
        source = cache / part['name']
        P['check_file'](source, part)
        with source.open('rb') as stream:
            for block in iter(lambda: stream.read(1 << 20), b''):
                out.write(block)


def acquire_n8n(cache, recipe, jobs):
    blobs = recipe['blobs']
    directory = private_dir(cache / 'n8n-blobs')
    manifest_pin = {'name':N8N_CHILD, 'sha256':N8N_CHILD, 'size_bytes':blobs[N8N_CHILD]}
    opener = build_opener(P['SecureRedirect']())
    token_url = 'https://auth.docker.io/token?' + urlencode({'service':'registry.docker.io','scope':'repository:n8nio/n8n:pull'})
    token = P['read_json'](opener, Request(token_url), limit=65536)['token']
    require(type(token) is str and 0 < len(token) < 8192, 'invalid registry token')
    headers = {'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.manifest.v1+json'}
    download_parts(directory, [manifest_pin], 1, sources={N8N_CHILD:{'url': REGISTRY+'/manifests/sha256:'+N8N_CHILD,'headers':headers}})
    manifest = json.loads((directory/N8N_CHILD).read_bytes(), object_pairs_hook=T['unique'])
    actual = {manifest['config']['digest'][7:]:manifest['config']['size'], N8N_CHILD:blobs[N8N_CHILD]}
    actual.update({r['digest'][7:]:r['size'] for r in manifest['layers']})
    require(manifest['schemaVersion']==2 and actual==blobs, 'upstream n8n manifest does not match signed recipe')
    parts = [{'name':d, 'sha256':d, 'size_bytes':n} for d,n in blobs.items() if d != N8N_CHILD]
    download_parts(directory, parts, jobs, sources={p['name']:{'url':REGISTRY+'/blobs/sha256:'+p['name'],'headers':headers} for p in parts})
    return directory


def write_n8n(out, recipe, directory):
    with tarfile.open(fileobj=out, mode='w|', format=tarfile.USTAR_FORMAT) as tar:
        for name in ('index.json','oci-layout'):
            raw = recipe['metadata'][name].encode('ascii')
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(raw), 0o644
            tar.addfile(entry, io.BytesIO(raw))
        for digest, size in sorted(recipe['blobs'].items()):
            path = directory/digest
            P['check_file'](path, {'sha256':digest,'size_bytes':size})
            entry = tarfile.TarInfo('blobs/sha256/'+digest)
            entry.size, entry.mode = size, 0o644
            with path.open('rb') as stream:
                tar.addfile(entry, stream)


def acquire_ubuntu(cache, recipe, jobs):
    require(recipe == U['RECIPE'], 'unexpected Ubuntu base recipe')
    directory = private_dir(cache/'ubuntu-base-blobs')
    opener = build_opener(P['SecureRedirect']())
    token_url = 'https://auth.docker.io/token?' + urlencode({'service':'registry.docker.io','scope':'repository:library/ubuntu:pull'})
    token = P['read_json'](opener, Request(token_url), limit=65536)['token']
    require(type(token) is str and 0<len(token)<8192,'invalid registry token')
    headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.oci.image.manifest.v1+json'}
    registry='https://registry-1.docker.io/v2/library/ubuntu'
    manifest_pin={'name':U['CHILD'],'sha256':U['CHILD'],'size_bytes':1392}
    download_parts(directory,[manifest_pin],1,sources={U['CHILD']:{'url':registry+'/manifests/sha256:'+U['CHILD'],'headers':headers}})
    manifest=json.loads((directory/U['CHILD']).read_bytes(),object_pairs_hook=T['unique'])
    layers=list(reversed(recipe['layers']))
    require(manifest['schemaVersion']==2 and [(r['digest'],r['size']) for r in manifest['layers']]==
            [('sha256:'+r['upstream_sha256'],r['upstream_size_bytes']) for r in layers],'Ubuntu registry layers differ from signed recipe')
    config=manifest['config']; digest=config['digest'][7:]; size=config['size']
    require(I['HASH'].fullmatch(digest) and type(size) is int and 0<size<=1<<20,'invalid Ubuntu config pin')
    pins=[{'name':digest,'sha256':digest,'size_bytes':size}]
    pins.extend({'name':r['upstream_sha256'],'sha256':r['upstream_sha256'],'size_bytes':r['upstream_size_bytes']} for r in layers)
    download_parts(directory,pins,jobs,sources={r['name']:{'url':registry+'/blobs/sha256:'+r['name'],'headers':headers} for r in pins})
    value=json.loads((directory/digest).read_bytes(),object_pairs_hook=T['unique'])
    require(value['rootfs']['diff_ids']==['sha256:'+r['diff_sha256'] for r in layers],'Ubuntu base diff IDs differ')
    return directory


def acquire_gated(cache, rows, jobs):
    directory = private_dir(cache / 'hf-blobs')
    parts = [{'name':r['sha256'], 'sha256':r['sha256'], 'size_bytes':r['size_bytes']} for r in rows]
    missing = [p for p in parts if not (directory/p['name']).is_file()]
    if missing:
        token = os.environ.get('HF_TOKEN')
        if not token:
            require(sys.stdin.isatty(), 'set HF_TOKEN for unattended pyannote retrieval')
            token = getpass.getpass('Hugging Face read token for pyannote (hidden): ')
        require(0 < len(token) < 8192 and '\n' not in token and '\r' not in token, 'invalid Hugging Face token')
        sources = {r['sha256']:{'url':HF_BASE+HF_REVISION+'/'+quote(r['owner']['path'],safe='/')+'?download=true',
                                  'headers':{'Authorization':'Bearer '+token}} for r in rows}
        download_parts(directory, parts, jobs, sources=sources)
    else:
        for part in parts:
            P['check_file'](directory/part['name'],part)
    return directory


def run(args):
    os.umask(0o077)
    cache = private_dir(args.assets)
    medium = private_dir(args.medium)
    require(not cache.is_relative_to(medium) and not medium.is_relative_to(cache), 'use independent cache and medium directories')
    with (cache/'.download.lock').open('ab') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        kit, plan = controls(cache, valid_base(args.base))
        selected = I['selection'](kit, args.scope, args.model)
        by_path = {r['path']:r for r in plan['files'].values()}
        rows = [by_path[r['path']] for r in selected]
        parts = {p['name']:p for r in rows for p in public_parts(r)}
        print(f'{args.scope}: {len(rows)} signed files, {sum(r["size_bytes"] for r in rows)/1e9:.2f} GB total', flush=True)
        download_parts(cache, list(parts.values()), args.jobs, base=args.base)
        gated = [r for r in rows if r.get('owner',{}).get('method') == 'huggingface-pinned' and not (medium/r['path']).is_file()]
        hf = acquire_gated(cache, gated, args.jobs) if gated else None
        for row in rows:
            target = private_target(medium,row['path'])
            if target.is_file():
                P['check_file'](target,row)
                continue
            if 'parts' in row:
                if len(row['parts']) == 1:
                    part = row['parts'][0]
                    P['check_file'](cache/part['name'],row)
                    if cache.stat().st_dev == medium.stat().st_dev:
                        os.link(cache/part['name'],target,follow_symlinks=False)
                        continue
                seal_file(target,row,lambda out:copy_parts(row['parts'],cache,out))
            elif row['owner']['method'] == 'docker-hub-oci-ustar':
                blobs = acquire_n8n(cache,row['owner'],args.jobs)
                seal_file(target,row,lambda out:write_n8n(out,row['owner'],blobs))
            elif row['owner']['method'] == U['RECIPE']['method']:
                helper=U['verified_helper'](HERE,P['check_file'])
                blobs=acquire_ubuntu(cache,row['owner'],args.jobs)
                seal_file(target,row,lambda out:U['write_embeddings'](out,row,cache,blobs,helper,P['check_file']))
            elif row['owner']['method'] == 'inline-metadata':
                seal_file(target,row,lambda out:out.write(row['owner']['data'].encode()))
            else:
                seal_file(target,row,lambda out:copy_parts([{'name':row['sha256'],**{k:row[k] for k in ('sha256','size_bytes')}}],hf,out))
        for name in I['TRUST_FILES']:
            raw = (cache/name).read_bytes()
            seal_file(medium/name,{'sha256':hashlib.sha256(raw).hexdigest(),'size_bytes':len(raw)},lambda out:out.write(raw))
        result = I['run']('verify',medium,KIT_SHA,args.scope,args.model)
        print(json.dumps(result,sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--assets',type=Path,required=True)
    parser.add_argument('--medium',type=Path,required=True)
    parser.add_argument('--scope',choices=('basic','full'),default='full')
    parser.add_argument('--model',choices=sorted(I['MODELS']),default='gemma-4-e4b-it-q6-k')
    parser.add_argument('--jobs',type=int,choices=range(1,9),default=4)
    parser.add_argument('--base',default=BASE)
    try:
        run(parser.parse_args())
    except (OSError,ValueError,RuntimeError,KeyError,TypeError) as error:
        parser.exit(2,f'AMD delivery refused: {error}\n')

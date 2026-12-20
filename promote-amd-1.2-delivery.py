#!/usr/bin/env python3
"""Verify private delivery staging, then link only the signed AMD public files."""

import argparse
import fcntl
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from urllib.request import Request, build_opener


HERE = Path(__file__).resolve().parent
S = runpy.run_path(str(HERE / 'stage-amd-1.2-delivery.py'))
D = S['D']

PROMOTE = '''import hashlib,json,os,stat,sys
from pathlib import Path
stage,public=map(Path,sys.argv[1:3]); mode=sys.argv[3]; pins=json.load(sys.stdin)
assert stage.resolve()==stage and public.resolve()==public and stage!=public
assert stage.stat().st_uid==os.getuid() and public.stat().st_uid==os.getuid()
def check(path,pin):
    info=path.lstat(); assert path.resolve()==path and stat.S_ISREG(info.st_mode) and info.st_size==pin['size_bytes'],str(path)
    h=hashlib.sha256()
    with path.open('rb') as f:
        for data in iter(lambda:f.read(1<<20),b''): h.update(data)
    assert h.hexdigest()==pin['sha256'],str(path)
for pin in pins:
    name=pin['name']; assert '/' not in name and not name.startswith('.')
    dst=public/name; src=stage/name
    if '-mac-' in name:
        check(dst,pin)
    else:
        check(src,pin)
        if os.path.lexists(dst): check(dst,pin)
if mode=='publish':
    for pin in pins:
        name=pin['name']; dst=public/name; src=stage/name
        if not os.path.lexists(dst):
            src.chmod(0o644); os.link(src,dst,follow_symlinks=False)
        assert dst.stat().st_mode & 0o444
    print(json.dumps({'result':'published','files':len(pins)}))
else:
    print(json.dumps({'result':'verified','files':len(pins)}))
'''


def promote(args):
    _, plan = D['authenticate'](args.controls)
    with (args.controls / 'upload.lock').open('ab') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        parts = {p['name']:p for row in plan['files'].values() for p in D['public_parts'](row)}
        pins = list(parts.values())
        # Announce the public index last; never overwrite another release's names.
        for name in (*D['I']['TRUST_FILES'], D['SIGNATURE'], D['RELEASE']):
            raw = (args.controls / name).read_bytes()
            pin = {'name': name, 'size_bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}
            state = json.loads(subprocess.check_output(S['command'](S['SERVER'],S['STAT'],args.stage,name,len(raw),pin['sha256'])))
            if not state['complete']:
                offset=state['offset']
                D['require'](hashlib.sha256(raw[:offset]).hexdigest()==state['sha256'],'control partial differs')
                subprocess.run(S['command'](S['SERVER'],S['RECEIVE'],args.stage,name,len(raw),pin['sha256'],offset),input=raw[offset:],check=True)
            pins.append(pin)
        mode = 'publish' if args.publish else 'verify'
        result = subprocess.check_output(S['command'](S['SERVER'], PROMOTE, args.stage, args.public, mode), input=json.dumps(pins).encode())
        print(result.decode(),end='',flush=True)
        if args.publish:
            opener=build_opener(D['P']['SecureRedirect']())
            for pin in pins:
                url=f"{D['BASE']}/{pin['name']}"
                request=Request(url,headers={'Range':'bytes=0-0','Accept-Encoding':'identity'})
                with D['P']['open_response'](opener,request) as response:
                    D['require'](response.status==206 and response.headers.get('Content-Range')==f"bytes 0-0/{pin['size_bytes']}"
                                 and len(response.read(2))==1,'public range or length mismatch: '+pin['name'])
            # Verify public control bytes, not just HTTP status.
            for pin in pins[-5:]:
                with D['P']['open_response'](opener,Request(f"{D['BASE']}/{pin['name']}",headers={'Accept-Encoding':'identity'})) as response:
                    raw=response.read(pin['size_bytes']+1)
                D['require'](len(raw)==pin['size_bytes'] and hashlib.sha256(raw).hexdigest()==pin['sha256'],'public control bytes differ')
            print(json.dumps({'result':'public_readback_pass','parts':len(parts),'controls':5}),flush=True)


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controls',type=Path,required=True)
    parser.add_argument('--stage',required=True)
    parser.add_argument('--public',required=True)
    parser.add_argument('--publish',action='store_true',help='expose verified files; default only verifies private staging')
    promote(parser.parse_args())

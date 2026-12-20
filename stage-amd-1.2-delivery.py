#!/usr/bin/env python3
"""Stream new signed AMD parts into private Finserver staging; reuse Apple parts."""

import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import shlex
import subprocess
import time


HERE = Path(__file__).resolve().parent
D = runpy.run_path(str(HERE / 'download-amd-1.2.py'))
AMD = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlias=bunker-amd',
       '-o', 'UserKnownHostsFile='+str(Path.home()/'.config/bunker-ops/amd-known-hosts'), 'bunkerai@192.168.1.20']
SERVER = ['ssh', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes', 'todolist-deploy']


def command(ssh, code, *args):
    return [*ssh, shlex.join(['python3', '-IB', '-c', code, *map(str,args)])]


STAT = '''import hashlib,json,os,stat,sys
from pathlib import Path
def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        for b in iter(lambda:f.read(1<<20),b''): h.update(b)
    return h.hexdigest()
root=Path(sys.argv[1]); name=sys.argv[2]; size=int(sys.argv[3]); want=sys.argv[4]
assert root.resolve()==root and root.stat().st_uid==os.getuid() and '/' not in name
final=root/name; partial=root/('.'+name+'.partial')
assert not (final.exists() and partial.exists())
if final.exists():
    assert final.resolve()==final and final.is_file() and final.stat().st_size==size
    assert digest(final)==want
    print(json.dumps({'complete':True,'offset':size,'sha256':want}))
elif partial.exists():
    assert partial.resolve()==partial and stat.S_ISREG(partial.lstat().st_mode) and partial.stat().st_uid==os.getuid()
    assert partial.stat().st_size<=size
    print(json.dumps({'complete':False,'offset':partial.stat().st_size,'sha256':digest(partial)}))
else:
    assert not final.is_symlink() and not partial.is_symlink()
    print(json.dumps({'complete':False,'offset':0,'sha256':hashlib.sha256(b'').hexdigest()}))
'''
SOURCE = '''import hashlib,os,stat,sys
from pathlib import Path
root,path,offset,length,prefix,expected=sys.argv[1:]; root=Path(root); p=root/path
offset,length,prefix=map(int,(offset,length,prefix))
assert root.resolve()==root and p.resolve()==p and p.is_relative_to(root) and stat.S_ISREG(p.lstat().st_mode)
with p.open('rb') as f:
    f.seek(offset); h=hashlib.sha256(); left=prefix
    while left:
        b=f.read(min(1<<20,left)); assert b; h.update(b); left-=len(b)
    assert h.hexdigest()==expected,'partial prefix does not match signed source'
    left=length-prefix
    while left:
        b=f.read(min(1<<20,left)); assert b; sys.stdout.buffer.write(b); left-=len(b)
'''
RECEIVE = '''import hashlib,os,stat,sys
from pathlib import Path
root,name,size,want,offset=sys.argv[1:]; root=Path(root); size,offset=int(size),int(offset)
assert root.resolve()==root and root.stat().st_uid==os.getuid() and '/' not in name
final=root/name; partial=root/('.'+name+'.partial'); assert not os.path.lexists(final)
if offset:
    assert partial.resolve()==partial and stat.S_ISREG(partial.lstat().st_mode) and partial.stat().st_size==offset
    mode='ab'
else:
    mode='ab' if partial.exists() and partial.resolve()==partial and partial.stat().st_size==0 else 'xb'
with partial.open(mode) as f:
    remaining=size-offset
    while remaining:
        b=sys.stdin.buffer.read(min(1<<20,remaining))
        if not b: raise OSError('incomplete transfer, retain partial')
        f.write(b); remaining-=len(b)
    assert not sys.stdin.buffer.read(1); f.flush(); os.fsync(f.fileno())
h=hashlib.sha256()
with partial.open('rb') as f:
    for b in iter(lambda:f.read(1<<20),b''): h.update(b)
assert h.hexdigest()==want,'received part digest differs'
assert not final.exists(); partial.rename(final)
'''
READBACK = '''import hashlib,json,sys
from pathlib import Path
public,stage=map(Path,sys.argv[1:]); pins=json.load(sys.stdin); total=0
for p in pins:
    root=public if '-mac-' in p['name'] else stage; name=p['name']; assert '/' not in name
    f=root/name; assert f.resolve()==f and f.is_file() and f.stat().st_size==p['size_bytes'], name
    h=hashlib.sha256()
    with f.open('rb') as s:
        for b in iter(lambda:s.read(1<<20),b''): h.update(b)
    assert h.hexdigest()==p['sha256'],name
    total+=p['size_bytes']
print(json.dumps({'verified_parts':len(pins),'verified_bytes':total,'result':'pass'}))
'''


def stage(args):
    _, plan = D['authenticate'](args.controls)
    with (args.controls/'upload.lock').open('ab') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        transfers = []
        all_parts = {}
        for row in plan['files'].values():
            offset = 0
            for part in D['public_parts'](row):
                all_parts[part['name']] = part
                if '-amd-' in part['name']:
                    relative=None if row.get('owner',{}).get('method')==D['U']['RECIPE']['method'] else row['path']
                    transfers.append((relative,offset,part))
                offset += part['size_bytes']
        transfers.sort(key=lambda t:(t[2]['size_bytes'],t[2]['name']))
        total = sum(p['size_bytes'] for _,_,p in transfers)
        done = 0
        for index,(relative,offset,part) in enumerate(transfers,1):
            name, size, digest = part['name'], part['size_bytes'], part['sha256']
            for attempt in range(8):
                state = json.loads(subprocess.check_output(command(SERVER,STAT,args.stage,name,size,digest)))
                if state['complete']:
                    break
                if relative is None:
                    D['require'](args.ubuntu_fragment is not None,'provide exact public Ubuntu fragment')
                    D['P']['check_file'](args.ubuntu_fragment,part)
                    with args.ubuntu_fragment.open('rb') as source:
                        prefix=hashlib.sha256(); left=state['offset']
                        while left:
                            block=source.read(min(left,1<<20))
                            D['require'](bool(block),'truncated fragment prefix')
                            prefix.update(block);left-=len(block)
                        D['require'](prefix.hexdigest()==state['sha256'],'fragment partial differs')
                        receive=subprocess.run(command(SERVER,RECEIVE,args.stage,name,size,digest,state['offset']),stdin=source)
                    source_rc=0
                else:
                    source = subprocess.Popen(command(AMD,SOURCE,args.amd_media,relative,offset,size,state['offset'],state['sha256']),stdout=subprocess.PIPE)
                    try:
                        receive = subprocess.run(command(SERVER,RECEIVE,args.stage,name,size,digest,state['offset']),stdin=source.stdout)
                    finally:
                        source.stdout.close()
                        source_rc = source.wait()
                if source_rc == receive.returncode == 0:
                    break
                # A non-network error changes neither the sealed parts nor the source.
                # A persisted partial must pass its exact source prefix check before retry.
                if 255 not in (source_rc,receive.returncode):
                    raise RuntimeError(f'part {name} refused: source={source_rc} destination={receive.returncode}')
                if attempt == 7:
                    raise RuntimeError(f'network retry limit for {name}')
                time.sleep(min(2**attempt,30))
            state = json.loads(subprocess.check_output(command(SERVER,STAT,args.stage,name,size,digest)))
            assert state['complete']
            done += size
            print(json.dumps({'stage':'new_part_verified','part':name,'completed':index,'count':len(transfers),
                              'bytes':done,'total':total}),flush=True)
        result = subprocess.check_output(command(SERVER,READBACK,args.public,args.stage),input=json.dumps(list(all_parts.values())).encode())
        print(result.decode(),end='',flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--controls',type=Path,required=True)
    parser.add_argument('--amd-media',required=True)
    parser.add_argument('--stage',required=True)
    parser.add_argument('--public',required=True)
    parser.add_argument('--ubuntu-fragment',type=Path)
    stage(parser.parse_args())

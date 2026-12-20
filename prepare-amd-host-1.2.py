#!/usr/bin/env python3
"""Verify and extract the signed Ubuntu prerequisite packages without installing them."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import tarfile


I = runpy.run_path(str(Path(__file__).with_name('install-amd-rc19.py')))
KIT_SHA = 'd507ecfe211f4840ed971331c624d5a30220c610b5192ab45da0dc36b0449f55'
require = I['require']


def package_filename(name, version, arch, filename):
    # apt encodes Debian version epochs as %3a and preserves ~ in versions.
    return (re.fullmatch(r'[a-z0-9][a-z0-9+.-]*', name)
            and re.fullmatch(r'[0-9A-Za-z.+:~_-]+', version)
            and arch in ('amd64', 'all')
            and filename == f'{name}_{version.replace(":", "%3a")}_{arch}.deb')


def extract(media, target):
    os.umask(0o077)
    media=I['canonical_dir'](media)
    I['check_host']()
    kit,_=I['read_trust'](media,KIT_SHA)
    pin=kit['assets']['host-packages']
    I['verify_asset'](media,pin)
    target=target.absolute()
    require(not target.is_relative_to(media) and not target.exists(),'use a new output directory outside signed media')
    with tarfile.open(media/pin['path'],'r:') as archive:
        meta={'packages.tsv','platform.tsv','roots.lock','ubuntu.sources'}
        table=archive.extractfile('host-packages/packages.tsv').read(1<<20)
        require(0<len(table)<1<<20,'invalid host package inventory')
        packages={}
        for line in table.decode('ascii').splitlines():
            name,version,arch,digest,size,filename=line.split('\t')
            require(package_filename(name,version,arch,filename)
                    and filename not in packages and I['HASH'].fullmatch(digest) and int(size)>0,'invalid host package row')
            packages[filename]=(digest,int(size))
        files={'host-packages/'+name for name in meta}|{'host-packages/debs/'+name for name in packages}
        members=archive.getmembers()
        require({m.name for m in members if m.isfile()}==files and len([m for m in members if m.isfile()])==len(files)
                and all(m.isfile() or m.isdir() and m.name in ('host-packages','host-packages/debs') for m in members),'unexpected host archive member')
        target.mkdir(mode=0o700)
        for member in members:
            if not member.isfile(): continue
            path=target/Path(member.name).relative_to('host-packages')
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            digest=hashlib.sha256(); size=0
            with archive.extractfile(member) as source, path.open('xb') as out:
                for block in iter(lambda:source.read(1<<20),b''):
                    out.write(block); digest.update(block); size+=len(block)
            require(size==member.size,'truncated host package')
            if path.parent.name=='debs':
                require((digest.hexdigest(),size)==packages[path.name],'host package differs from signed inventory')
    print(json.dumps({'result':'verified','packages':len(packages),'directory':str(target),'installed':False},sort_keys=True))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--media',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args()
    extract(args.media,args.output)

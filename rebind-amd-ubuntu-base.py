#!/usr/bin/env python3
"""Prepare a successor delivery index without changing the signed AMD kit."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy


HERE=Path(__file__).resolve().parent
I=runpy.run_path(str(HERE/'install-amd-rc19.py'))
P=runpy.run_path(str(HERE/'amd-part-transport.py'))
U=runpy.run_path(str(HERE/'amd-ubuntu-base.py'))
OLD_SHA='9e0e6ec1796b3ee44606d4c1367ad5ca38d2b4375feb826e75ca6a5d9e25d273'
KIT_SHA='d507ecfe211f4840ed971331c624d5a30220c610b5192ab45da0dc36b0449f55'
RELEASE='amd-1.2-release.json'
SIGNATURE='amd-1.2-release.sig'


def build(args):
    os.umask(0o077)
    kit,_=I['read_trust'](args.original,KIT_SHA)
    raw=(args.original/RELEASE).read_bytes()
    I['require'](hashlib.sha256(raw).hexdigest()==OLD_SHA,'original delivery index differs')
    index=I['TRUST']['signed_json'](args.original/RELEASE,args.original/SIGNATURE,args.original/I['KEY'],trusted_key=I['PRODUCT_KEY'])
    I['require'](set(index['files'])==set(kit['assets']),'original delivery does not cover kit')
    row=index['files']['embeddings'];pin=kit['assets']['embeddings']
    I['require'](all(row[k]==v for k,v in pin.items()) and 'parts' in row,'unexpected original embedding binding')
    P['check_file'](args.reconstructed,pin)
    P['check_file'](args.fragment,U['FRAGMENT'])
    index['files']['embeddings']={**pin,'owner':U['RECIPE']}
    args.output.mkdir(mode=0o700)
    for name in I['TRUST_FILES']:
        (args.output/name).write_bytes((args.original/name).read_bytes())
    output=(json.dumps(index,indent=2,sort_keys=True)+'\n').encode()
    (args.output/RELEASE).write_bytes(output)
    print(hashlib.sha256(output).hexdigest())


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--original',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p.add_argument('--reconstructed',type=Path,required=True);p.add_argument('--fragment',type=Path,required=True)
    build(p.parse_args())

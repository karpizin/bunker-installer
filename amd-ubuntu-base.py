"""Exact direct upstream recovery of the signed embeddings Ubuntu base."""

import hashlib
from pathlib import Path
import platform
import subprocess


CHILD = '59ece4bf6b7ecc5850550e13c2703fd252715fa4b0108bddb402651f68274c4c'
FRAGMENT = {'name':'bunker-1.2.0-amd-e1152b36ffd0333f7961373334dd5b1eba6139197184100195ef673c27da138f.part0001',
            'sha256':'e1152b36ffd0333f7961373334dd5b1eba6139197184100195ef673c27da138f','size_bytes':23846770}
LAYERS = [
    {'kind':'small','offset':22030848,'size_bytes':390,'sha256':'7b2a702766e39a23c641437df6cb8a2e27c8542896a5073fc0336c74d406f82b',
     'upstream_sha256':'061e132f606220c8d42ae98242ab863bbc69f6f6c8c843fe203da74664d22264','upstream_size_bytes':407,
     'diff_sha256':'2faec1a7ba5675d02a8054de36490762767e2835908df06b02bb211480fea98c'},
    {'kind':'large','offset':23843840,'size_bytes':41862408,'sha256':'f0a83ec6cc7eabbfc9a62e453cc72a0850c891ee290f72e3caf7791ac87515d2',
     'upstream_sha256':'07873f573b71b12308b6c7fe38318dd9970613a2c6bc77b3bfe5cb60a7bee04f','upstream_size_bytes':42167406,
     'diff_sha256':'3c7800c452bd4c947dec045a278222202f8c9ab67626452146456aa02ca85676'},
]
RECIPE = {'method':'docker-hub-ubuntu-base-recompose','child':CHILD,'fragment':FRAGMENT,'layers':LAYERS}
HELPERS = {
    ('Linux','x86_64'): {'name':'amd-base-recompress-linux-amd64','size_bytes':2068628,'sha256':'deb639d881eededb5859796c95c8f5e3985e865e5e5754369c6f44ea4903f470'},
    ('Darwin','arm64'): {'name':'amd-base-recompress-darwin-arm64','size_bytes':2011458,'sha256':'e806c37d86e533cd1bc26a2f54068e6f2d95ff9e92ed814cf38e1360d3338136'},
}


def public_parts(row):
    if row.get('owner',{}).get('method') == RECIPE['method']:
        return [row['owner']['fragment']]
    return row.get('parts', [])


def copy_n(source, out, length):
    while length:
        raw=source.read(min(length,1<<20))
        if not raw: raise ValueError('truncated public embedding fragment')
        out.write(raw); length-=len(raw)


def splice_fragment(out, source, layers, size, write_layer):
    position=0
    for layer in layers:
        if not position<=layer['offset']<layer['offset']+layer['size_bytes']<=size:
            raise ValueError('invalid embedding layer extent')
        copy_n(source,out,layer['offset']-position)
        write_layer(out,layer)
        position=layer['offset']+layer['size_bytes']
    copy_n(source,out,size-position)
    if source.read(1):raise ValueError('unexpected trailing public fragment bytes')


def verified_helper(directory, check_file):
    pin=HELPERS.get((platform.system(),platform.machine()))
    if pin is None:raise ValueError('Ubuntu base reconstruction requires Linux AMD64 or Apple Silicon')
    helper=directory/pin['name']; check_file(helper,pin)
    return helper


def write_embeddings(out, row, cache, blobs, helper, check_file):
    if row['owner']!=RECIPE:raise ValueError('unexpected Ubuntu reconstruction recipe')
    fragment=cache/FRAGMENT['name']; check_file(fragment,FRAGMENT)
    def write_layer(target,layer):
        path=blobs/layer['upstream_sha256']
        check_file(path,{'sha256':layer['upstream_sha256'],'size_bytes':layer['upstream_size_bytes']})
        digest=hashlib.sha256(); remaining=layer['size_bytes']
        with subprocess.Popen([str(helper),layer['kind'],str(path)],stdout=subprocess.PIPE) as proc:
            for block in iter(lambda:proc.stdout.read(1<<20),b''):
                if len(block)>remaining:
                    proc.terminate();raise ValueError('recompressed base layer exceeded signed length')
                digest.update(block);target.write(block);remaining-=len(block)
            if proc.wait()!=0 or remaining or digest.hexdigest()!=layer['sha256']:
                raise ValueError('recompressed base layer differs from signed pin')
    with fragment.open('rb') as source:
        splice_fragment(out,source,LAYERS,row['size_bytes'],write_layer)

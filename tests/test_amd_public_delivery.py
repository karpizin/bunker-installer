import hashlib
import io
import json
import os
from pathlib import Path
import runpy
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[1]
D = runpy.run_path(str(ROOT/'download-amd-1.2.py'))
R = runpy.run_path(str(ROOT/'run-amd-1.2.py'))


def pin(data):
    return {'size_bytes':len(data), 'sha256':hashlib.sha256(data).hexdigest()}


class DeliveryTests(unittest.TestCase):
    def test_embeddings_must_use_exact_direct_base_recipe(self):
        asset={'path':'payload/embeddings/file.tar','size_bytes':65709568,'sha256':'a'*64}
        row={**asset,'owner':json.loads(json.dumps(D['U']['RECIPE']))}
        plan={'schema':'bunker.amd395-public-delivery/v1','release':'v1.2-amd','target':'linux/amd64','kit_sha256':D['KIT_SHA'],
              'files':{'embeddings':row}}
        self.assertEqual(D['validate_delivery'](plan,{'assets':{'embeddings':asset}}),plan)
        self.assertEqual(D['public_parts'](row),[D['U']['FRAGMENT']])
        row['owner']['layers'][0]['offset']+=1
        with self.assertRaisesRegex(ValueError,'Ubuntu base reconstruction'):
            D['validate_delivery'](plan,{'assets':{'embeddings':asset}})
        plan['files']['embeddings']={**asset,'parts':[]}
        with self.assertRaisesRegex(ValueError,'differs'):
            D['validate_delivery'](plan,{'assets':{'embeddings':asset}})

    def test_embedding_fragment_splice_preserves_signed_offsets(self):
        splice=D['U']['splice_fragment']; layers=[{'offset':2,'size_bytes':3},{'offset':7,'size_bytes':2}]
        def layer(out,row):out.write(b'X'*row['size_bytes'])
        out=io.BytesIO();splice(out,io.BytesIO(b'abcdef'),layers,11,layer)
        self.assertEqual(out.getvalue(),b'abXXXcdXXef')
        with self.assertRaisesRegex(ValueError,'truncated'):
            splice(io.BytesIO(),io.BytesIO(b'abcde'),layers,11,layer)
        with self.assertRaisesRegex(ValueError,'trailing'):
            splice(io.BytesIO(),io.BytesIO(b'abcdefg'),layers,11,layer)

    def test_signed_apt_epoch_and_tilde_filenames(self):
        match = runpy.run_path(str(ROOT/'prepare-amd-host-1.2.py'))['package_filename']
        self.assertTrue(match('libaudit1','1:4.1.2-1ubuntu0.1','amd64','libaudit1_1%3a4.1.2-1ubuntu0.1_amd64.deb'))
        self.assertTrue(match('node-acorn','8.16.0+ds+~cs25.18.7-4','all','node-acorn_8.16.0+ds+~cs25.18.7-4_all.deb'))
        self.assertFalse(match('libaudit1','1:4.1.2','amd64','../libaudit1_1%3a4.1.2_amd64.deb'))
        self.assertFalse(match('pkg','1/../../outside','all','pkg_1/../../outside_all.deb'))

    def test_promotion_refuses_collision_before_exposing_any_new_file(self):
        code = runpy.run_path(str(ROOT/'promote-amd-1.2-delivery.py'))['PROMOTE']
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            stage, public = root/'stage', root/'public'
            stage.mkdir(); public.mkdir()
            (stage/'first').write_bytes(b'one'); (stage/'second').write_bytes(b'two')
            (public/'second').write_bytes(b'foreign')
            pins = [{'name':'first', **pin(b'one')}, {'name':'second', **pin(b'two')}]
            cmd = [sys.executable,'-IB','-c',code,str(stage),str(public),'publish']
            result = subprocess.run(cmd,input=json.dumps(pins).encode(),capture_output=True)
            self.assertNotEqual(result.returncode,0)
            self.assertFalse((public/'first').exists())
            self.assertEqual((public/'second').read_bytes(),b'foreign')
            (public/'second').write_bytes(b'two')
            result = subprocess.run(cmd,input=json.dumps(pins).encode(),capture_output=True,check=True)
            self.assertEqual(json.loads(result.stdout)['result'],'published')
            self.assertTrue((public/'first').samefile(stage/'first'))
            self.assertFalse((public/'second').samefile(stage/'second'))

    def test_signed_part_coverage_and_no_path_escape(self):
        asset = {'path':'payload/file.bin', **pin(b'fixture')}
        kit = {'assets':{'fixture':asset}}
        part = {'name':'bunker-1.2.0-amd-'+'a'*64+'.part0001', **pin(b'fixture')}
        plan = {'schema':'bunker.amd395-public-delivery/v1','release':'v1.2-amd','target':'linux/amd64',
                'kit_sha256':D['KIT_SHA'],'files':{'fixture':{**asset,'parts':[part]}}}
        self.assertEqual(D['validate_delivery'](plan,kit),plan)
        for bad in ('../outside','https://foreign.example/file','bunker-1.2.0-amd-'+'a'*64+'.part001'):
            old=part['name']; part['name']=bad
            with self.assertRaises(ValueError):
                D['validate_delivery'](plan,kit)
            part['name']=old
        part['size_bytes']+=1
        with self.assertRaisesRegex(ValueError,'sum'):
            D['validate_delivery'](plan,kit)

    def test_n8n_cannot_be_substituted_by_a_public_part(self):
        asset={'path':'payload/n8n.tar',**pin(b'x')}
        plan={'schema':'bunker.amd395-public-delivery/v1','release':'v1.2-amd','target':'linux/amd64','kit_sha256':D['KIT_SHA'],
              'files':{'n8n-engine':{**asset,'parts':[]}}}
        with self.assertRaisesRegex(ValueError,'differs'):
            D['validate_delivery'](plan,{'assets':{'n8n-engine':asset}})

    def test_assembly_fails_closed_and_keeps_first_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); target=root/'payload'
            with self.assertRaises(ValueError):
                D['seal_file'](target,pin(b'expected'),lambda out:out.write(b'wrong'))
            self.assertFalse(target.exists())
            self.assertEqual((root/'.payload.assemble-partial').read_bytes(),b'wrong')
            with self.assertRaisesRegex(ValueError,'previous assembly failure'):
                D['seal_file'](target,pin(b'expected'),lambda out:out.write(b'expected'))

    def test_n8n_ustar_reconstruction_is_byte_stable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve(); blob=b'fixture'
            digest=pin(blob)['sha256']; (root/digest).write_bytes(blob)
            recipe={'metadata':{'index.json':'{}','oci-layout':'{}'},'blobs':{digest:len(blob)}}
            first,second=io.BytesIO(),io.BytesIO()
            D['write_n8n'](first,recipe,root); D['write_n8n'](second,recipe,root)
            self.assertEqual(first.getvalue(),second.getvalue())
            with tarfile.open(fileobj=io.BytesIO(first.getvalue()),mode='r:') as tar:
                self.assertEqual(tar.getnames(),['index.json','oci-layout','blobs/sha256/'+digest])
                self.assertEqual(tar.extractfile('blobs/sha256/'+digest).read(),blob)
            (root/digest).write_bytes(b'substituted')
            with self.assertRaises(ValueError):
                D['write_n8n'](io.BytesIO(),recipe,root)

    def test_gated_metadata_only_accepts_pinned_source(self):
        role='protocolist-diarization-config'; asset={'path':'payload/config.yaml',**pin(b'x')}
        plan={'schema':'bunker.amd395-public-delivery/v1','release':'v1.2-amd','target':'linux/amd64','kit_sha256':D['KIT_SHA'],
              'files':{role:{**asset,'owner':{'method':'huggingface-pinned','revision':D['HF_REVISION'],'path':'config.yaml'}}}}
        self.assertEqual(D['validate_delivery'](plan,{'assets':{role:asset}}),plan)
        plan['files'][role]['owner']['path']='other.yaml'
        with self.assertRaisesRegex(ValueError,'gated model source'):
            D['validate_delivery'](plan,{'assets':{role:asset}})

    def test_console_relay_only_binds_localhost_and_owner_socket(self):
        class Echo(socketserver.BaseRequestHandler):
            def handle(self):
                data=self.request.recv(1024)
                self.request.sendall(data)
        with tempfile.TemporaryDirectory(dir='/tmp') as tmp:
            endpoint=Path(tmp).resolve()/'console.sock'
            target=R['LocalTCP'](('127.0.0.1',0),Echo)
            inner=R['unix_to_tcp'](endpoint,target.server_address[1])
            outer=R['tcp_to_unix'](0,endpoint)
            self.assertEqual(outer.server_address[0],'127.0.0.1')
            self.assertEqual(endpoint.stat().st_mode & 0o777,0o600)
            for server in (target,inner,outer):
                threading.Thread(target=server.serve_forever,daemon=True).start()
            try:
                with socket.create_connection(outer.server_address,timeout=3) as client:
                    client.sendall(b'fixture'); client.shutdown(socket.SHUT_WR)
                    self.assertEqual(client.recv(1024),b'fixture')
            finally:
                for server in (outer,inner,target):
                    server.shutdown(); server.server_close()


if __name__=='__main__':
    unittest.main()

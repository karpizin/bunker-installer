#!/usr/bin/env python3
"""Run the signed AMD 1.2 installer in its qualified private namespaces."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import re
import runpy
import signal
import socket
import socketserver
import stat
import subprocess
import sys
import threading
import time


HERE = Path(__file__).resolve().parent
I = runpy.run_path(str(HERE/'install-amd-rc19.py'))
require = I['require']
KIT_SHA = 'd507ecfe211f4840ed971331c624d5a30220c610b5192ab45da0dc36b0449f55'
RUN_ID = re.compile(r'amd-rc19-[a-z0-9][a-z0-9-]{0,40}')


def owned_dir(path):
    path = path.absolute()
    require(path.resolve(strict=True) == path and path.is_dir() and path.stat().st_uid == os.getuid()
            and stat.S_IMODE(path.stat().st_mode) == 0o700, 'expected a private directory owned by the operator')
    return path


def copy_stream(source, dest):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            dest.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dest.shutdown(socket.SHUT_WR)
        except OSError:
            pass


def relay_pair(a,b):
    writer = threading.Thread(target=copy_stream,args=(a,b),daemon=True)
    writer.start()
    copy_stream(b,a)
    writer.join()


class LocalTCP(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class PrivateUnix(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def tcp_to_unix(port, endpoint):
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as peer:
                peer.connect(str(endpoint))
                relay_pair(self.request,peer)
    return LocalTCP(('127.0.0.1',port),Handler)


def unix_to_tcp(endpoint, port):
    require(not os.path.lexists(endpoint), 'private relay socket already exists')
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with socket.create_connection(('127.0.0.1',port),timeout=10) as peer:
                peer.settimeout(None)
                relay_pair(self.request,peer)
    server = PrivateUnix(str(endpoint),Handler)
    endpoint.chmod(0o600)
    return server


def fields(args):
    media = I['canonical_dir'](args.media)
    kit,_ = I['read_trust'](media,KIT_SHA)
    I['check_host']()
    driver = kit['assets'][I['DRIVER_ROLE']]
    I['verify_asset'](media,driver)
    D = runpy.run_path(str(media/driver['path']))
    D['check_host_baseline'](media/kit['assets']['host-packages']['path'])
    plan = kit['assets'][I['PLAN_ROLE']]
    plan = D['read_json'](media/plan['path'],digest=plan['sha256'])
    rows = D['validate_plan'](plan,kit,args.scope,args.model)
    ports = {row['id']:row['port'] for row in rows}
    return media,kit,ports


def setup(args, media, kit):
    root = args.root.absolute()
    if not root.exists():
        root.mkdir(mode=0o700)
    root = owned_dir(root)
    require(not root.is_relative_to(media) and not media.is_relative_to(root)
            and root.stat().st_dev==media.stat().st_dev, 'use separate private roots on the same filesystem')
    prepared = root/(args.scope+'-prepared')
    runtime = root/'r'
    session = root/(args.run_id+'-session')
    require(RUN_ID.fullmatch(args.run_id) and (not args.resume_from or RUN_ID.fullmatch(args.resume_from)), 'invalid run identity')
    if not args.resume_from:
        require(not any(root.iterdir()), 'fresh installation requires empty root')
        prepared.mkdir(mode=0o700)
        (prepared/'payload').mkdir(mode=0o700)
        runtime.mkdir(mode=0o700)
    else:
        owned_dir(prepared)
        owned_dir(runtime)
        prior=json.loads((runtime/args.resume_from/'activation.json').read_bytes(),object_pairs_hook=I['TRUST']['unique'])
        require(prior['phase']=='stopped' and prior['first_failure'] is None and prior['identity']['prepared']==str(prepared)
                and prior['identity']['manifest_sha256']==KIT_SHA and prior['identity']['scope']==args.scope
                and prior['identity']['model']==args.model, 'resume requires the same cleanly stopped installation')
        require(json.loads((runtime/'active-run.json').read_bytes())['run'] is None, 'another run owns the installation')
    session.mkdir(mode=0o700)
    if args.scope=='full':
        native=runtime/args.run_id/'xdg-run/systemd'
        require(not (runtime/args.run_id).exists(), 'run identity already exists')
        for directory in (native.parent.parent,native.parent,native):
            directory.mkdir(mode=0o700)
        (native/'private').touch(mode=0o600,exist_ok=False)
        require(len(os.fsencode(str(native.parent/'libpod/tmp/rootlessport4294967295/.bp.sock')))<=107,
                'use a shorter installation root for Podman Unix sockets')
        payload=media/'payload'
    else:
        view=root/'selected'
        if not args.resume_from:
            view.mkdir(mode=0o700)
            for record in I['selection'](kit,'basic',args.model):
                target=view/record['path']
                target.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
                os.link(media/record['path'],target,follow_symlinks=False)
                require(target.samefile(media/record['path']), 'selected media inode differs')
        payload=owned_dir(view/'payload')
        require({p.relative_to(view).as_posix() for p in view.rglob('*') if p.is_file()}==
                {r['path'] for r in I['selection'](kit,'basic',args.model)},'Basic selected view changed')
        for record in I['selection'](kit,'basic',args.model):
            require((view/record['path']).samefile(media/record['path']), 'selected media inode changed')
    return root,prepared,runtime,session,payload


def activation(args, prepared, runtime, action):
    command=['/usr/bin/python3','-IB',str(HERE/'activate-amd-rc19.py'),action,'--prepared',str(prepared),
             '--runtime-root',str(runtime),'--run-id',args.run_id,'--manifest-sha256',KIT_SHA,'--scope',args.scope,'--model',args.model]
    if action=='resume':
        command.extend(('--resume-from',args.resume_from))
        if args.n8n_config:
            command.extend(('--n8n-config',str(args.n8n_config.absolute())))
    if action!='stop' and args.n8n_admin:
        command.append('--n8n-admin')
    return command


def worker(args):
    media,kit,ports=fields(args)
    root=owned_dir(args.root)
    prepared,runtime,session=root/(args.scope+'-prepared'),root/'r',root/(args.run_id+'-session')
    require({name for _,name in socket.if_nameindex()}=={'lo'},'worker must be inside private loopback namespace')
    stop=threading.Event()
    signal.signal(signal.SIGTERM,lambda *_:stop.set())
    signal.signal(signal.SIGINT,lambda *_:stop.set())
    action='resume' if args.resume_from else 'start'
    if action=='start':
        subprocess.run(['/usr/bin/python3','-IB',str(HERE/'install-amd-rc19.py'),'prepare','--media-root',str(media),
                        '--manifest-sha256',KIT_SHA,'--scope',args.scope,'--model',args.model,
                        '--state-dir',str(prepared),'--reuse-readonly-payload'],check=True)
    owned=False
    servers=[]
    try:
        rc=subprocess.run(activation(args,prepared,runtime,action)).returncode
        owned=(runtime/args.run_id/'activation.json').is_file()
        if rc!=0:
            raise RuntimeError('signed activation failed; see retained journal')
        for name,port in [('console',ports['console'])]+([('editor',ports['n8n-engine'])] if args.n8n_admin else []):
            server=unix_to_tcp(session/(name+'.sock'),port)
            servers.append(server)
            threading.Thread(target=server.serve_forever,daemon=True).start()
        (session/'ready').touch(mode=0o600,exist_ok=False)
        while not stop.wait(0.5) and not (session/'stop.request').exists():
            pass
    finally:
        for server in servers:
            server.shutdown()
            server.server_close()
        if owned:
            result=subprocess.run(activation(args,prepared,runtime,'stop'))
            if result.returncode!=0:
                print('Stop not confirmed. Retaining private namespace for operator recovery.',file=sys.stderr,flush=True)
                (session/'recovery-required').touch(mode=0o600,exist_ok=False)
                # Do not destroy the owning namespace on an unconfirmed stop.
                while True:
                    time.sleep(5)


# Only fixed mount operations run as root. The accepted driver runs as the operator.
NAMESPACE = '''set -eu
ip link set lo up
test "$(ip -o link show | wc -l)" = 1
test -z "$(ip route show)" && test -z "$(ip -6 route show)"
mount --bind "$3" "$3"
mount -o remount,bind,ro "$3"
mount --bind "$4" "$4"
mount -o remount,bind,ro "$4"
mount --bind "$4" "$5"
mount -o remount,bind,ro "$5"
if test "$6" != '-'; then mount --bind "/run/user/$1/systemd/private" "$6"; fi
uid=$1; gid=$2; home=$7; shift 7
exec /usr/bin/setpriv --reuid "$uid" --regid "$gid" --init-groups /usr/bin/env -i HOME="$home" PATH=/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C.UTF-8 "$@"
'''


def launch(args):
    media,kit,ports=fields(args)
    require(not args.n8n_admin or args.scope=='full','n8n editor requires Full')
    require(args.n8n_config is None or args.scope=='full' and args.resume_from and not args.n8n_admin,'n8n config requires enrolled Full resume')
    root,prepared,runtime,session,payload=setup(args,media,kit)
    servers=[]
    try:
        servers.append(tcp_to_unix(args.port,session/'console.sock'))
        if args.n8n_admin:
            servers.append(tcp_to_unix(args.editor_port,session/'editor.sock'))
        worker_args=['/usr/bin/python3','-IB',str(Path(__file__).resolve()),'--worker',*sys.argv[1:]]
        systemd=str(runtime/args.run_id/'xdg-run/systemd/private') if args.scope=='full' else '-'
        child=subprocess.Popen(['sudo','-n','/usr/bin/unshare','--mount','--propagation','private','--net','/bin/sh','-c',NAMESPACE,'sh',
                                str(os.getuid()),str(os.getgid()),str(media),str(payload),str(prepared/'payload'),systemd,str(Path.home()),*worker_args],
                                start_new_session=True)
        for server in servers:
            threading.Thread(target=server.serve_forever,daemon=True).start()
        shown=False
        try:
            while child.poll() is None:
                if (session/'ready').exists() and not shown:
                    print(f'Console: http://127.0.0.1:{args.port}/ (Ctrl-C to stop)',flush=True)
                    if args.n8n_admin: print(f'n8n editor: http://127.0.0.1:{args.editor_port}/',flush=True)
                    shown=True
                if (session/'recovery-required').exists():
                    print('Recovery required; leave this process running until the owned stop is verified.',file=sys.stderr,flush=True)
                    break
                time.sleep(0.5)
        except KeyboardInterrupt:
            (session/'stop.request').touch(mode=0o600,exist_ok=True)
        return child.wait()
    finally:
        for server in servers:
            # Shutdown is only valid after serving begins; close the socket even on launch refusal.
            if 'child' in locals(): server.shutdown()
            server.server_close()


def main():
    os.umask(0o077)
    require(os.geteuid()!=0,'run as the non-root installation owner')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--media',type=Path,required=True)
    parser.add_argument('--root',type=Path,required=True)
    parser.add_argument('--scope',choices=('basic','full'),required=True)
    parser.add_argument('--model',choices=sorted(I['MODELS']),default='gemma-4-e4b-it-q6-k')
    parser.add_argument('--run-id',required=True)
    parser.add_argument('--resume-from')
    parser.add_argument('--port',type=int,default=18083)
    parser.add_argument('--editor-port',type=int,default=15678)
    parser.add_argument('--n8n-admin',action='store_true')
    parser.add_argument('--n8n-config',type=Path)
    parser.add_argument('--worker',action='store_true',help=argparse.SUPPRESS)
    args=parser.parse_args()
    require(1024<=args.port<=65535 and 1024<=args.editor_port<=65535 and args.port!=args.editor_port,'invalid local ports')
    if args.worker:
        worker(args)
        return 0
    return launch(args)


if __name__=='__main__':
    try:
        raise SystemExit(main())
    except (OSError,ValueError,RuntimeError,KeyError,subprocess.SubprocessError) as error:
        print(f'AMD installation refused: {error}',file=sys.stderr)
        raise SystemExit(2)

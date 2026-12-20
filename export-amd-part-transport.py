"""Export the platform-neutral HTTP transport from the released Apple downloader."""

import ast
import hashlib
from pathlib import Path
import sys


PIN = '6231277135942619c99899162f1096d9bc979dd9633d0eb4dc0cec1990febdc2'
NAMES = {'Retryable', 'SecureRedirect', 'partial_path', 'local_size', 'Progress', 'verify_part', 'open_response',
         'transfer_once', 'fetch_part', 'read_json'}
HEADER = '''# Generated from the v1.2-apple downloader (7b894ae), exact transport functions.
import hashlib
import http.client
import json
import os
from pathlib import Path
import runpy
import ssl
import sys
import threading
import time
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

T = runpy.run_path(str(Path(__file__).with_name("macos-media-transport.py")))
require = T["require"]
BLOCK = 1 << 20
RETRYABLE_HTTP = {408, 429, 500, 502, 503, 504}

def check_file(path, expected):
    source = T["own_file"](path)
    require(source.stat().st_size == expected["size_bytes"], "asset differs from signed size")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for block in iter(lambda: stream.read(BLOCK), b""):
            digest.update(block)
    require(digest.hexdigest() == expected["sha256"], "asset differs from signed SHA-256")

B = {"own_file": T["own_file"], "check_file": check_file}
'''


def main(source, output):
    raw = source.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == PIN
    text = raw.decode()
    nodes = [node for node in ast.parse(text).body if isinstance(node, (ast.ClassDef, ast.FunctionDef)) and node.name in NAMES]
    assert {node.name for node in nodes} == NAMES
    result = HEADER + '\n\n' + '\n\n'.join(ast.get_source_segment(text, node) for node in nodes) + '\n'
    compile(result, str(output), 'exec')
    with output.open('x') as out:
        out.write(result)


if __name__ == '__main__':
    main(Path(sys.argv[1]), Path(sys.argv[2]))

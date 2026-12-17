#!/usr/bin/env python3
"""Export the reviewed Apple Wiki wire code without importing the Mac runtime."""

import argparse
import ast
from hashlib import sha256
from pathlib import Path


PINS = {
    "bunker_macos_wiki_indexer.py": "56842b22fe29ced3cb0f494ede770fa29aab09ba28bece863fb1fb2eb039df3b",
    "bunker_macos_full_engine.py": "c2e943f46343e2b81e7c25719f3291e7e835e0dcddf636731270137bd302001b",
    "bunker_macos_full_generation.py": "de7fef8207a1351a2dc300e0c5ea591fd052faa550e91b1878ce62ea2d737324",
}
HEADER = """# Generated verbatim from the pinned Apple Full transport; do not edit.
from dataclasses import dataclass
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import time
from urllib.parse import quote, unquote
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener
from uuid import NAMESPACE_URL, uuid5


class GenerationError(ValueError):
    pass
"""


def block(text, node):
    first = min((item.lineno for item in getattr(node, "decorator_list", [])), default=node.lineno)
    return "\n".join(text.splitlines()[first - 1:node.end_lineno])


def named(tree, name):
    node, = (item for item in tree.body if getattr(item, "name", None) == name
             or isinstance(item, ast.Assign) and any(isinstance(target, ast.Name) and target.id == name
                                                     for target in item.targets))
    return node


def export(install):
    sources = {}
    for filename, pin in PINS.items():
        raw = (install / filename).read_bytes()
        if sha256(raw).hexdigest() != pin:
            raise ValueError(f"{filename} differs from the reviewed Apple source")
        text = raw.decode("utf-8")
        sources[filename] = text, ast.parse(text)
    engine, tree = sources["bunker_macos_full_engine.py"]
    body = [HEADER.rstrip(), block(engine, named(tree, "WIKI_BODY_LIMIT"))]
    generation, tree = sources["bunker_macos_full_generation.py"]
    body.extend(block(generation, named(tree, name)) for name in ("DIGEST", "require", "WikiEmbedding"))
    worker, tree = sources["bunker_macos_wiki_indexer.py"]
    body.extend(block(worker, named(tree, name)) for name in (
        "FRAME_LIMIT", "BATCH", "TOKEN_LIMIT", "LIBZIM_ZH_NOTICE", "Source", "_NoRedirect", "measure",
        "embeddings", "upload_batches", "exchange", "worker_frame",
    ))
    pump = named(named(tree, "Indexer"), "_pump")
    body.append("class StockPump:\n" + block(worker, pump))
    result = "\n\n\n".join(body)
    ast.parse(result)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-install", type=Path, required=True)
    args = parser.parse_args()
    print(export(args.apple_install))

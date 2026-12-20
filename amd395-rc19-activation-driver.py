#!/usr/bin/env python3
"""Start and stop the verified RC19 topology in a dedicated AMD lab namespace."""

import argparse
import base64
import errno
import hashlib
import hmac
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path, PurePosixPath
import re
import runpy
import secrets
import select
import shlex
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import closing, contextmanager
from io import BytesIO
from threading import Event, Lock
from types import SimpleNamespace


PROTOCOL = "bunker.amd395-activation-driver/v1"
PLAN_SCHEMA = "bunker.amd395-service-plan/v1"
RELEASE = "v1.2.0-rc19"
MANIFEST = "linux-amd395-rc19-kit.json"
PLAN = "payload/amd395-rc19-services.json"
JOURNAL = "driver-state.json"
STOP_PORT_GRACE_SECONDS = 75
OWNER = "com.bunkerai.rc19.owner"
OWNER_ENV = "BUNKER_RC19_PROCESS_OWNER"
PROTOCOLIST_API = "module-protocolist"
PROTOCOLIST_WORKER = "protocolist-worker"
MEMORY = "module-memory"
MEMORY_DB = "pgvector"
MEMORY_RUNTIME = "memory-runtime"
MEMORY_WORKER = "memory-runtime-worker"
MEMORY_SERVICES = {MEMORY, MEMORY_DB, MEMORY_RUNTIME, MEMORY_WORKER}
MEDIA_LIBRARY = "module-media-library"
MEDIA_TRANSPORT = "mediaman-apple-transport"
MEDIA_TRANSPORT_SHA = "6cbced7f99950f6241de86575584c3d72efaa5028744265889e541f40b0ddf57"
MEDIA_CARRIER_SHA = "d3b75a2cca19890d3297cdc9f80710009c01cebbb9646c0ed1e5698115c06168"
MEDIA_IMAGE = "sha256:a64921660f0cbdb754ddbb5606621b69932e7cbe48660ca526e056986225bd53"
MEDIA_PORT = 8002
MEDIA_RELAY = "mediaman-embed-relay"
MEDIA_RELAY_PORT = 18001
MEDIA_RELAY_STATE = "mediaman-relay-status.json"
OPENCLAW = "module-openclaw"
OPENCLAW_CLIENT = "openclaw"
# Historical qualification model; installed runs bind OpenClaw to their own signed selection.
OPENCLAW_MODEL = "gemma-4-e4b-it-q6-k"
OPENCLAW_STATE = "/home/node/.openclaw"
OPENCLAW_CACHE = "/home/node/.cache"
OPENCLAW_STORE = "openclaw-oci"
OPENCLAW_SCRATCH = "openclaw-tmp"
OPENCLAW_PORT = 18789
OPENCLAW_MODEL_PORT = 18004
OPENCLAW_PROBE = "/startupz"
OPENCLAW_RELAY = "openclaw-model-relay"
OPENCLAW_TRANSPORT = "openclaw-apple-transport"
OPENCLAW_TRANSPORT_SHA = "944cafad6224815831af3fed5d0a667c6c0bef808e7340a4cf11923ea1e69d99"
OPENCLAW_CARRIER_SHA = "d0d5e2f5f530f6215622b939f7cb9f6c05a79e9c5d69e23b90f484d9c4af257c"
OPENCLAW_IMAGE = "sha256:4735ed99a5c13094b0a6f25f3b8e41f3ceaf2d492c975f1f1a641d5aeb212113"
OPENCLAW_REVISION = "7b6cefad6cfd8ec76a336520ed7904d7cf3f62b2"
NATIVE = {
    "gateway": ("gateway", None, None),
    "console": ("console", "console", "server.js"),
    "vulkan": ("vulkan-runtime", "vulkan", "llama-server"),
}
BASIC = set(NATIVE) | {"kiwix", "qdrant", "embeddings", "wiki-indexer", "whisper", "piper"}
FULL = BASIC | {
    "module-archivarius", "module-aura-home", "module-coder", "module-dataclerk", "module-geo",
    "module-mcp-adapter", MEDIA_LIBRARY, "module-n8n", OPENCLAW,
    PROTOCOLIST_API, PROTOCOLIST_WORKER, "aura-home-console", "n8n-engine", "valhalla", *MEMORY_SERVICES,
    "wiki-multilingual",
}
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
BASIC_RUN_ID = re.compile(r"amd-rc19-[a-z0-9][a-z0-9-]{0,40}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")
NATIVE_ENV = re.compile(r"(?:BUNKER_|LLM_|NEXT_|KIWIX_|QDRANT_|WHISPER_|PIPER_|EMBEDDING_|DEFAULT_|CHANNELS_)[A-Z0-9_]+|PORT|HOSTNAME|NODE_ENV")
PODMAN = "/usr/bin/podman"
NODE = "/usr/bin/node"
PYTHON = "/usr/bin/python3.14"
SYSTEMD_OCI_STORES = {"coder-oci", "wiki-oci"}
CODER = "module-coder"
CODER_PACKAGE = "bunker-module-coder"
CODER_JOB_PREFIX = "localhost/bunker-coder-runtime@"
CODER_JOB_MANIFEST = "sha256:9b98a8d37794ca093ba8d5afe1ffac52f5a15168b9b4e67594d86c20e14fa681"
ARCHIVARIUS = "module-archivarius"
ARCHIVARIUS_STORE = ARCHIVARIUS + "-store"
DATACLERK = "module-dataclerk"
DATACLERK_STORE = DATACLERK + "-store"
PROTOCOLIST_IMAGE = "sha256:29ec70fedc5b3becd8658cb9e456ffb69ca44e5375fce37e38e39ee4e8d94793"
PROTOCOLIST_CARRIER_SHA = "f463e007bba7973cd479326d39d659cb6caf51a920124429dbf5ef28a99532a9"
PROTOCOLIST_UID = PROTOCOLIST_GID = 999
PROTOCOLIST_INPUT, PROTOCOLIST_OUTPUT, PROTOCOLIST_RESERVE = 16384, 4096, 512
PROTOCOLIST_CONTEXT = PROTOCOLIST_INPUT + PROTOCOLIST_OUTPUT + PROTOCOLIST_RESERVE
PROTOCOLIST_GRANT = "/tmp/protocolist-model-grant"
PROTOCOLIST_GRANT_FILE = "model-grant"
PROTOCOLIST_FENCE = "protocolist-model-fence"
PROTOCOLIST_COMPLETIONS = "/v1/chat/completions"
PROTOCOLIST_STATE = "/var/lib/protocolist"
PROTOCOLIST_DIARIZATION = "pyannote/speaker-diarization-community-1"
PROTOCOLIST_MODELS = {
    "protocolist-gigaam-weights": "gigaam/v3_e2e_rnnt.ckpt",
    "protocolist-gigaam-tokenizer": "gigaam/v3_e2e_rnnt_tokenizer.model",
    "protocolist-diarization-metadata": PROTOCOLIST_DIARIZATION + "/.protocolist-model.json",
    "protocolist-diarization-config": PROTOCOLIST_DIARIZATION + "/config.yaml",
    "protocolist-diarization-embedding": PROTOCOLIST_DIARIZATION + "/embedding/pytorch_model.bin",
    "protocolist-diarization-plda": PROTOCOLIST_DIARIZATION + "/plda/plda.npz",
    "protocolist-diarization-transform": PROTOCOLIST_DIARIZATION + "/plda/xvec_transform.npz",
    "protocolist-diarization-segmentation": PROTOCOLIST_DIARIZATION + "/segmentation/pytorch_model.bin",
    "protocolist-whisper-turbo-q5": "whisper/ggml-large-v3-turbo-q5_0.bin",
    "protocolist-whisper-turbo": "whisper/ggml-large-v3-turbo.bin",
    "protocolist-whisper-vad": "whisper/ggml-silero-v6.2.0.bin",
}
PROTOCOLIST_READY = {"status": "ready", "pipeline_mode": "audio", "asr_engine": "whisper-gigaam"}
MEMORY_IMAGES = {
    MEMORY: "sha256:84fa827d33f418bfa98a87bd99e56cfb5b2ad0245cb509761399ea559f208c51",
    MEMORY_DB: "sha256:4c0c0efbd40e8ff42363074292654a7831cac506fc01a1c89627f1b1040ba341",
    MEMORY_RUNTIME: "sha256:e4c391dcd7e194d3d18c00bf5be48c050462f72d11ad37b8a0ce0ba2829e29df",
}
MEMORY_DB_ALIAS = "mem0plus-runtime-db"
MEMORY_RUNTIME_ALIAS = "mem0plus-runtime"
MEMORY_DB_DATA = "/var/lib/postgresql/data"
MEMORY_DB_SOCKET = "/var/run/postgresql"
MEMORY_PROVIDER_PORT = 8092
MEMORY_TOKEN_KEY = "full-config/BUNKER_MEMORY_TOKEN"
MEMORY_READY = {"backend": "mem0plus-runtime-v1"}
MEMORY_PRIVATE_PROBES = {
    "pg-isready": ("pg_isready", "-h", "127.0.0.1", "-U", "memory", "-d", "memory_runtime"),
    "memory-runtime-health": ("python", "-c",
                              "from urllib.request import urlopen; urlopen('http://127.0.0.1:8080/healthz', timeout=3)"),
    "memory-worker-heartbeat": ("python", "-c", "import os,sys,time; p='/tmp/memory_runtime_worker_heartbeat'; "
                                 "sys.exit(0 if os.path.exists(p) and 0 <= time.time()-os.path.getmtime(p) <= 90 else 1)"),
}
PORTLESS = {PROTOCOLIST_WORKER, MEMORY_DB, MEMORY_RUNTIME, MEMORY_WORKER, "wiki-indexer"}
AURA = "module-aura-home"
MCP_ADAPTER = "module-mcp-adapter"
MCP_CONFIG_TARGET = "/etc/bunker-mcp/connections.json"
N8N_ENGINE = "n8n-engine"
N8N_BRIDGE = "module-n8n"
N8N_CATALOG_TARGET = "/etc/bunker-n8n/workflows.json"
N8N_ENROLLED_PIN = "2728e653971cb3efa31fc7d70386816bb52d1676fa046ddf6d84471489b49e33"
N8N_CONFIG_SCHEMA = "bunker.macos-full-n8n/v1"
N8N_FILES = {name: "/etc/bunker-n8n/" + name for name in ("workflows.json", "api-key", "webhook-authorization")}
UNENROLLED_HEADERS = {AURA: "X-Bunker-Aura-State", MCP_ADAPTER: "X-Bunker-MCP-State",
                      N8N_BRIDGE: "X-Bunker-N8N-State"}
REGISTRY_ROLE = "full-module-registry"
REGISTRY_SCHEMA = "bunker.amd395-stock-module-registry/v1"
STOCK_GATEWAY_ROUTES = {
    "archivarius": (ARCHIVARIUS, "bunker-module-archivarius", 8092),
    "aura-home": ("module-aura-home", "bunker-module-aura-home", 8093),
    "dataclerk": (DATACLERK, "bunker-module-dataclerk", 8091),
    "geo": ("module-geo", "bunker-module-geo", 8098),
    "mcp-adapter": ("module-mcp-adapter", "bunker-module-mcp-adapter", 8098),
    "media-library": (MEDIA_LIBRARY, "bunker-module-mediaman", MEDIA_PORT),
    "n8n": (N8N_BRIDGE, "bunker-module-n8n", 8096),
    "protocolist": (PROTOCOLIST_API, None, 8093),
}
STOCK_MODULE_PINS = {
    "archivarius": "87043b9b8da4e02387fd9d15b91ee1b3a59c269ca9ce92a32731f3f583fd8690",
    "aura-home": "789522122124d9eadc8eb533a9720e466d2001f18660b4b72c93f8ba3252895d",
    "dataclerk": "b80b3ac4c8d6dde285ea69130b33e693d7365bc898eff6cd413c3dc8cae5db47",
    "geo": "3b920049ad491c0d4ed3425e77f674ed33e4877eb9fe247ea81b7b122a22cc93",
    "mcp-adapter": "f0378bc31b8fc5a06eb668bc32762e781edcb78fcf3972e4bee1a8b142848e4e",
    "media-library": "7ad1be4354262f1432068486e17563b2e90f73110667aab8ff5bb8531b534cdc",
    "n8n": "842b73a4f8a8910bf950af527dfadc9804417a23ef95ddbcd98f14e3d9b038e6",
    "protocolist": "4318069bdf61ec52aeb861e22fdd499096f6af52e408af94b2cfc8f4bbfcec97",
}
MINILM_SHA = "797b70c4edf85907fe0a49eb85811256f65fa0f7bf52166b147fd16be2be4662"
ROADS = "geo-road-ru-by-lt-lv-ee"
ROUTE_ENVELOPE = "russia-backbone/2026-12-12.1/routing.tar"
ROUTE_ENVELOPE_BYTES = 811223040
ROUTE_MEMBERS = {"metadata.json": 232, "valhalla.json": 6998, "valhalla_tiles.tar": 811212800}
VALHALLA_PORT = 8002
VALHALLA_COMMAND = ["/custom_files/valhalla.json", "1"]
GEO_CONTENT = "/var/lib/bunker-geo-content"
GEO_DATA = "/var/lib/bunker-geo"
GEO_TRUST_SHA = "d42e09532b864078f97d479af775fb6aa918dbf975524da031fb7db0e01ab12a"
GEO_PACKS = {
    "geo-world-low": ("world-low", "2026-11-23.1", 29126),
    "geo-world-z9": ("world-protomaps-z9", "2026-12-12.1", 1540563823),
    "geo-cities-z12": ("world-protomaps-cities-z12", "2026-12-12.1", 3171535904),
    "geo-world-names": ("world-gazetteer", "2026-11-23.1", 3629465),
    ROADS: ("russia-backbone", "2026-12-12.1", 9699757605),
}
GEO_EXPANDED_BYTES = sum(row[2] for row in GEO_PACKS.values()) + 65536
WIKI_ENTRY = "/usr/local/bin/kiwix-serve"
WIKI_PROBE = "/catalog/v2/entries"
WIKI_ROLES = {
    "wiki-en", "wiki-ru", "wiki-zh", "edia-en-top-nopic-2026-09", "edia-en-top1m-mini-2026-04",
    "edia-ru-top-maxi-2026-10", "edia-ru-top-nopic-2026-10", "edia-zh-top-maxi-2026-09", "edia-zh-top-nopic-2026-09",
}
WIKI_E5_ROLE = "wiki-multilingual"
WIKI_E5_WEIGHTS = "wiki-multilingual-model"
WIKI_TRANSPORT = "wiki-apple-transport"
WIKI_TRANSPORT_SHA = "ad74bcd4bb6e7b1478a46704cb91e1e80e7a6a556c3fe8f72c3bffd9cf02357a"
WIKI_FULL_ARCHIVES = ("wiki-ru", "wiki-zh")
WIKI_WORKER = "wiki-indexer"
WIKI_WORKER_STATE = "wiki-worker-status.json"
WIKI_E5_SHA = "3a98dd889ee152d923991c60df2fad21e39f7441a5ee302a0a050d5137993b60"
WIKI_E5_MODEL = "multilingual-e5-small"
WIKI_E5_GENERATION = hashlib.sha256(("bunker-wiki-e5-openai-384-float16/v1:" + WIKI_E5_SHA).encode()).hexdigest()
WIKI_E5_ENV = {
    "BUNKER_WIKI_MULTILINGUAL_GENERATION": WIKI_E5_GENERATION,
    "BUNKER_WIKI_MULTILINGUAL_MODEL": WIKI_E5_MODEL,
    "BUNKER_WIKI_MULTILINGUAL_SHA256": WIKI_E5_SHA,
    "BUNKER_WIKI_MULTILINGUAL_PROFILE": "e5",
    "BUNKER_WIKI_MULTILINGUAL_URL": "@url:wiki-multilingual",
}
WIKI_EN_SNAPSHOT = "wiki-en-snapshot"
WIKI_EN_SNAPSHOT_SHA = "4aadd8f47d7a4822d5d2c2e674d79e200bd2d5deaea558256824f0a17dfbfc1d"
WIKI_EN_ZIM_SHA = "9e75b5f03b4ff61864772d811bd9715c9cdc27a429229abb779aaa3cc3aa8e05"
WIKI_EN_GENERATION = "3638532365b07ca691857fbf61a17d52f925b8c2ef5e9624d4a10db719d21fb5"
WIKI_EN_COLLECTION = "wikipedia_gen_" + WIKI_EN_GENERATION
WIKI_EN_POINTS = 703159
COMPONENT_MOUNTS = {
    "embeddings": {"embedding-model": "/models/all-minilm.gguf"},
    "whisper": {"whisper-model": "/models/ggml-small.bin"},
    "piper": {
        "voice-en-model": "/models/en_US-lessac-medium.onnx",
        "voice-en-config": "/models/en_US-lessac-medium.onnx.json",
        "voice-ru-model": "/models/ru_RU-irina-medium.onnx",
        "voice-ru-config": "/models/ru_RU-irina-medium.onnx.json",
    },
}
HOST_ROOTS = {
    "python3", "python3.14-venv", "nodejs", "podman", "runc", "conmon", "uidmap", "slirp4netns", "passt",
    "openssl", "ca-certificates", "iproute2", "mesa-vulkan-drivers", "vulkan-tools", "libvulkan1", "libgomp1",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key")
        result[key] = value
    return result


def read_json(path, limit=4 << 20, digest=None):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) <= limit, "control file too large")
    require(digest is None or hashlib.sha256(raw).hexdigest() == digest, "control file digest mismatch")
    return json.loads(raw, object_pairs_hook=unique)


def write_journal(runtime, value, target=JOURNAL):
    fd, name = tempfile.mkstemp(prefix=".driver-", dir=runtime)
    with os.fdopen(fd, "w") as stream:
        json.dump(value, stream, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(name, runtime / target)
    fd = os.open(runtime, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def namespace():
    require(sys.platform == "linux" and os.geteuid() != 0 and hasattr(os, "pidfd_open")
            and hasattr(signal, "pidfd_send_signal"), "requires non-root Linux with pidfd support")
    require({name for _, name in socket.if_nameindex()} == {"lo"}, "requires a loopback-only network namespace")
    value = Path("/proc/self/ns/net").stat()
    initial = Path("/proc/1/ns/net")
    try:
        require(initial.stat().st_ino != value.st_ino, "refusing PID 1's network namespace")
    except PermissionError:
        # A non-root user may not inspect PID 1's namespace. The loopback check still applies.
        pass
    return [Path("/proc/sys/kernel/random/boot_id").read_text().strip(), value.st_dev, value.st_ino]


def private_mount(path, mountinfo):
    matches = []
    for line in mountinfo.splitlines():
        fields = line.partition(" - ")[0].split()
        if len(fields) >= 6:
            target = re.sub(r"\\(040|011|012|134)", lambda match: chr(int(match[1], 8)), fields[4])
            if target == str(path):
                matches.append(fields[6:])
    return len(matches) == 1 and not any(field.startswith(("shared:", "master:", "propagate_from:"))
                                         for field in matches[0])


def full_memory_socket(runtime, source, mountinfo, *, fresh):
    uid = os.geteuid()
    xdg = runtime / "xdg-run"
    systemd = xdg / "systemd"
    target = systemd / "private"
    for directory, child in ((xdg, systemd), (systemd, target)):
        info = directory.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == uid and stat.S_IMODE(info.st_mode) == 0o700
                and (not fresh or set(directory.iterdir()) == {child}), "expected a private Full user-manager socket directory")
    for path in (source, target):
        info = path.lstat()
        require(path.resolve(strict=True) == path and stat.S_ISSOCK(info.st_mode) and info.st_uid == uid,
                "expected the current user's manager socket")
    require(target.samefile(source) and private_mount(Path("/"), mountinfo) and private_mount(target, mountinfo),
            "expected the verified user-manager socket bind mounted privately for Full")


def full_mount_identity(runtime, *, fresh):
    source = Path("/run/user") / str(os.getuid()) / "systemd" / "private"
    full_memory_socket(runtime, source, Path("/proc/self/mountinfo").read_text(), fresh=fresh)
    info = Path("/proc/self/ns/mnt").stat()
    return [info.st_dev, info.st_ino]


def portable(path):
    value = PurePosixPath(path)
    require(not value.is_absolute() and value.parts and ".." not in value.parts
            and str(value) == path and "\\" not in path, "invalid relative path")
    return value


def validate_plan(plan, manifest, scope, model):
    require(type(plan) is dict and set(plan) == {"schema", "profiles"} and plan["schema"] == PLAN_SCHEMA
            and type(plan["profiles"]) is dict and set(plan["profiles"]) == {"basic", "full"}, "invalid service plan")
    return {name: validate_profile(plan["profiles"][name], manifest, name, model)
            for name in ("basic", "full")}[scope]


def wiki_bindings(assets, selected, scope):
    roles = {"wiki-en"} if scope == "basic" else WIKI_ROLES
    require({role for role in selected if role in assets and assets[role]["path"].endswith(".zim")} == roles,
            f"{scope} must select its exact signed Wiki archives")
    mounts = []
    targets = set()
    for role in sorted(roles):
        basename = portable(assets[role]["path"]).name
        require(re.fullmatch(r"[a-z0-9][a-z0-9_.-]*\.zim", basename) and basename not in targets,
                "Wiki archive names must be safe and unique")
        targets.add(basename)
        mounts.append({"source": "asset:" + role, "target": "/data/" + basename})
    return mounts


def enrolled_n8n_definition(document, port):
    row = document.get("n8n_enrolled")
    require(type(row) is dict and set(row) == {"sha256", "text"} and isinstance(row["text"], str),
            "signed enrolled n8n definition is missing")
    raw = row["text"].encode("utf-8")
    address = b"  endpoint: http://bunker-module-n8n:8096\n"
    require(row["sha256"] == N8N_ENROLLED_PIN == hashlib.sha256(raw).hexdigest()
            and len(raw) == 3934 and raw.count(address) == 1, "enrolled n8n definition differs from Apple source")
    return raw.replace(address, f"  endpoint: http://127.0.0.1:{port}\n".encode("ascii"))


def render_module_registry(document, ports):
    require(type(document) is dict and set(document) in ({"schema", "modules"}, {"schema", "modules", "n8n_enrolled"})
            and document["schema"] == REGISTRY_SCHEMA and type(document["modules"]) is dict
            and document["modules"].keys() == STOCK_GATEWAY_ROUTES.keys(), "incomplete signed stock module registry")
    rendered, bound = {}, set()
    for role, (service, alias, port) in STOCK_GATEWAY_ROUTES.items():
        row = document["modules"][role]
        require(type(row) is dict and set(row) == {"sha256", "text"} and isinstance(row["text"], str),
                f"invalid signed registry entry: {role}")
        raw = row["text"].encode("utf-8")
        require(0 < len(raw) <= 64 << 10 and hashlib.sha256(raw).hexdigest() == row["sha256"]
                and re.findall(rb"^id: ([a-z0-9-]+)$", raw, re.MULTILINE) == [role.encode("ascii")],
                f"stock module identity differs: {role}")
        require(row["sha256"] == STOCK_MODULE_PINS[role], f"expected exact RC19 {role} definition")
        target = ports.get(service)
        require(type(target) is int and 1024 <= target <= 65535 and target not in bound,
                f"invalid or shared signed Gateway port: {role}")
        bound.add(target)
        if alias is None:
            require(raw.count(b"  endpoint_env: BUNKER_PROTOCOLIST_URL\n") == 1
                    and not re.search(rb"^  endpoint:", raw, re.MULTILINE), "unexpected stock Protocolist endpoint")
        else:
            old = f"  endpoint: http://{alias}:{port}\n".encode("ascii")
            require(raw.count(old) == 1 and len(re.findall(rb"^  endpoint:", raw, re.MULTILINE)) == 1
                    and not re.search(rb"^  endpoint_env:", raw, re.MULTILINE),
                    f"unexpected signed Gateway endpoint field: {role}")
            raw = raw.replace(old, f"  endpoint: http://127.0.0.1:{target}\n".encode("ascii"))
        rendered[role] = raw
    if "n8n_enrolled" in document:
        enrolled_n8n_definition(document, ports[N8N_BRIDGE])
    return rendered


def read_n8n_config(path):
    require(path.is_absolute() and path.resolve(strict=True) == path, "n8n enrollment requires a canonical private file")
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        before = os.fstat(stream.fileno())
        require(stat.S_ISREG(before.st_mode) and before.st_uid == os.geteuid() and stat.S_IMODE(before.st_mode) == 0o600
                and before.st_nlink == 1 and 0 < before.st_size <= 256 << 10, "n8n enrollment must be an owner-only file")
        raw = stream.read((256 << 10) + 1)
        after = os.fstat(stream.fileno())
        require(len(raw) == before.st_size and (before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_mtime_ns, after.st_ctime_ns), "n8n enrollment changed during read")
    return parse_n8n_config(raw)


def parse_n8n_config(raw):
    # Same enrollment schema and validation as the accepted Apple Full runner.
    def unique(pairs):
        row = dict(pairs)
        require(len(row) == len(pairs), "duplicate n8n enrollment field")
        return row

    try:
        row = json.loads(raw, object_pairs_hook=unique)
    except (UnicodeError, json.JSONDecodeError):
        raise ValueError("invalid n8n enrollment JSON") from None
    require(type(row) is dict and row.keys() == {"schema", "api_key", "webhook_authorization", "workflows"}
            and row["schema"] == N8N_CONFIG_SCHEMA, "invalid n8n enrollment fields")
    api, auth, flows = row["api_key"], row["webhook_authorization"], row["workflows"]
    require(type(api) is str and re.fullmatch(r"[A-Za-z0-9._~-]{16,2048}", api)
            and type(auth) is str and re.fullmatch(r"(?:Bearer )?[A-Za-z0-9._~-]{16,2048}", auth),
            "n8n requires an API key and a private webhook authorization value")
    require(type(flows) is list and 1 <= len(flows) <= 100, "n8n requires an explicit nonempty workflow allowlist")
    fields = {"alias", "display_name", "description", "workflow_id", "webhook_path"}
    options = {"timeout_seconds": (1, 120), "max_input_bytes": (2, 65536)}
    seen, paths = set(), set()
    for flow in flows:
        require(type(flow) is dict and fields <= flow.keys() <= fields | options.keys(), "invalid n8n workflow fields")
        for name, limit in (("display_name", 128), ("description", 512)):
            value = flow[name]
            require(type(value) is str and value.strip() == value and value.isprintable()
                    and 0 < len(value.encode()) <= limit, "invalid n8n workflow metadata")
        alias, webhook = flow["alias"], flow["webhook_path"]
        require(type(alias) is str and re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", alias) and alias not in seen
                and type(flow["workflow_id"]) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", flow["workflow_id"])
                and type(webhook) is str and len(webhook) <= 256 and re.fullmatch(r"/webhook/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+", webhook)
                and webhook not in paths, "invalid or duplicate n8n workflow alias, ID or production webhook")
        for name, (minimum, maximum) in options.items():
            require(name not in flow or type(flow[name]) is int and minimum <= flow[name] <= maximum,
                    "n8n workflow limit is out of bounds")
        seen.add(alias)
        paths.add(webhook)
    return {"workflows.json": json.dumps({"workflows": flows}, ensure_ascii=True).encode("ascii"),
            "api-key": api.encode("ascii"), "webhook-authorization": auth.encode("ascii")}


def wiki_e5_service(port, image):
    weights = "/models/multilingual-e5-small-q8.gguf"
    return {"id": WIKI_E5_ROLE, "after": ["embeddings"], "port": port, "probe": "/health",
            "image": image, "entrypoint": "/opt/llama/vulkan/llama-server", "uid": 10001, "gid": 10001,
            "mounts": [{"source": "asset:" + WIKI_E5_WEIGHTS, "target": weights}], "env": {},
            "argv": ["--model", weights, "--alias", WIKI_E5_MODEL, "--device", "none", "--n-gpu-layers", "0",
                     "--embedding", "--pooling", "mean", "--ctx-size", "512", "--parallel", "1",
                     "--threads", "2", "--host", "127.0.0.1", "--port", "@port", "--no-webui", "--offline"]}


def wiki_full_worker(image):
    return {"id": WIKI_WORKER, "after": ["qdrant", WIKI_E5_ROLE], "port": None, "probe": "scheduled",
            "image": image, "entrypoint": None, "uid": 10001, "gid": 10001, "mounts": [], "env": {},
            "argv": [], "archives": list(WIKI_FULL_ARCHIVES)}


def minilm_service(port, image):
    weights = "/models/all-minilm.gguf"
    return {"id": "embeddings", "after": [], "port": port, "probe": "/health",
            "image": image, "entrypoint": "/opt/llama/vulkan/llama-server", "uid": 10001, "gid": 10001,
            "mounts": [{"source": "asset:embedding-model", "target": weights}], "env": {},
            "argv": ["--device", "none", "--n-gpu-layers", "0", "--embedding", "--pooling", "mean",
                     "--alias", "all-minilm", "--model", weights, "--host", "127.0.0.1", "--port", "@port",
                     "--threads", "2", "--ctx-size", "512", "--offline"]}


def qdrant_service(port, image):
    return {"id": "qdrant", "after": [], "port": port, "probe": "/collections", "image": image,
            "entrypoint": None, "uid": 10001, "gid": 10001, "argv": [],
            "env": {"QDRANT__SERVICE__HOST": "127.0.0.1", "QDRANT__SERVICE__HTTP_PORT": "@port",
                    "QDRANT__STORAGE__SNAPSHOTS_PATH": "/qdrant/storage/snapshots",
                    "QDRANT__TELEMETRY_DISABLED": "true"},
            "mounts": [{"source": "asset:" + WIKI_EN_SNAPSHOT, "target": "/mnt/index.snapshot"},
                       {"source": "state:storage", "target": "/qdrant/storage"}]}


def geo_service(port, image, expansion):
    road_id, road_version, _ = GEO_PACKS[ROADS]
    return {"id": "module-geo", "after": ["valhalla"], "port": port, "probe": "/health", "image": image,
            "entrypoint": "/usr/local/bin/bunker-geo", "uid": 10001, "gid": 10001, "argv": [], "expand_bytes": expansion,
            "env": {"BUNKER_GEO_ADDR": "@listen", "BUNKER_GEO_DATA_DIR": GEO_DATA,
                    "BUNKER_GEO_CONTENT_ROOT": GEO_CONTENT, "BUNKER_GEO_VALHALLA_URL": "http://geo-valhalla:8002",
                    "BUNKER_GEO_ROUTING_REGION": road_id, "BUNKER_GEO_ROUTING_VERSION": road_version},
            "mounts": [{"source": "state:workspace", "target": GEO_DATA}]}


def store_bridge_service(module, port, store_port, image):
    # Project the two stock Compose roles into the signed, loopback-only plan.
    prefix = module.upper()
    ark = module == "archivarius"
    records, backups = f"/var/lib/{module}", f"/var/backups/{module}"
    store_env = {"LISTEN_ADDR": "@listen", f"{prefix}_DATA_DIR": records, f"{prefix}_BACKUP_DIR": backups}
    if not ark:
        store_env.update(DATACLERK_REQUIRE_HYBRID="true", DATACLERK_EMBEDDING_PROFILE="auto",
                         DATACLERK_EMBEDDING_MODEL="all-minilm", DATACLERK_EMBEDDING_URL="@url:embeddings",
                         DATACLERK_SUMMARY_URL="@openai:vulkan", DATACLERK_SUMMARY_MODEL="@selected-model")
    return {"id": f"module-{module}", "after": [] if ark else ["embeddings", "vulkan"],
            "port": port, "store_port": store_port, "probe": "/health",
            "image": image, "entrypoint": f"/usr/local/bin/{module}-bridge", "uid": 10001, "gid": 10001,
            "argv": [], "env": {"LISTEN_ADDR": "@listen", f"{prefix}_URL": "@store-url"}, "mounts": [],
            "store": {"entrypoint": f"/usr/local/bin/{module}-store", "probe": "/api/health" if ark else "/health",
                      "status": 200 if ark else 204, "env": store_env,
                      "mounts": [{"source": "state:records", "target": records},
                                 {"source": "state:backups", "target": backups}]}}


def archivarius_service(port, store_port, image):
    return store_bridge_service("archivarius", port, store_port, image)


def dataclerk_service(port, store_port, image):
    return store_bridge_service("dataclerk", port, store_port, image)


def protocolist_service(name, port=None):
    require(name in {PROTOCOLIST_API, PROTOCOLIST_WORKER}, "unknown Protocolist service")
    worker = name == PROTOCOLIST_WORKER
    env = {"HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "PYANNOTE_METRICS_ENABLED": "0",
           "PROTOCOLIST_PIPELINE_MODE": PROTOCOLIST_READY["pipeline_mode"],
           "PROTOCOLIST_ASR_ENGINE": PROTOCOLIST_READY["asr_engine"], "PROTOCOLIST_WHISPER_THREADS": "3",
           "PROTOCOLIST_DATABASE_URL": "sqlite:///" + PROTOCOLIST_STATE + "/protocolist.db",
           "PROTOCOLIST_STORAGE_DIR": PROTOCOLIST_STATE + "/assets",
           "PROTOCOLIST_WORK_DIR": PROTOCOLIST_STATE + "/jobs", "PROTOCOLIST_CONFIG_DIR": PROTOCOLIST_STATE + "/config",
           "PROTOCOLIST_BACKUP_DIR": PROTOCOLIST_STATE + "/backups",
           "PROTOCOLIST_OPERATIONS_LOCK_PATH": PROTOCOLIST_STATE + "/operations.lock"}
    if worker:
        env.update(PROTOCOLIST_LLM_AUTH_MODE="worker-grant", PROTOCOLIST_LLM_MODEL="@selected-model",
                   PROTOCOLIST_LLM_URL="@protocolist-gateway", PROTOCOLIST_LLM_WORKER_GRANT_FILE=PROTOCOLIST_GRANT,
                   PROTOCOLIST_LLM_CONTEXT_TOKENS=str(PROTOCOLIST_CONTEXT),
                   PROTOCOLIST_LLM_MAX_TOKENS=str(PROTOCOLIST_OUTPUT),
                   PROTOCOLIST_LLM_INPUT_RESERVE_TOKENS=str(PROTOCOLIST_RESERVE))
    else:
        env.update(PROTOCOLIST_LISTEN_HOST="127.0.0.1", PROTOCOLIST_LISTEN_PORT="@port")
    return {"id": name, "after": [PROTOCOLIST_API, "gateway"] if worker else [], "port": None if worker else port,
            "probe": "protocolist-heartbeat" if worker else "/health/ready", "image": PROTOCOLIST_IMAGE,
            "entrypoint": "/app/.venv/bin/" + (PROTOCOLIST_WORKER if worker else "protocolist-api"),
            "uid": PROTOCOLIST_UID, "gid": PROTOCOLIST_GID, "argv": [], "env": env,
            "mounts": [{"source": "state:protocolist-data", "target": PROTOCOLIST_STATE},
                       *({"source": "asset:" + role, "target": "/models/" + relative}
                         for role, relative in PROTOCOLIST_MODELS.items())]}


def exact_option(args, option, aliases, value):
    matches = [i for i, arg in enumerate(args) if arg.split("=", 1)[0] in (option, *aliases)]
    return len(matches) == 1 and args[matches[0]:matches[0] + 2] == [option, value]


def memory_service(name, port=None):
    require(name in MEMORY_SERVICES, "unknown Memory service")
    image = MEMORY_IMAGES[MEMORY_RUNTIME if name == MEMORY_WORKER else name]
    health = {MEMORY: "/health", MEMORY_DB: "pg-isready", MEMORY_RUNTIME: "memory-runtime-health",
              MEMORY_WORKER: "memory-worker-heartbeat"}
    after = {MEMORY: [MEMORY_RUNTIME], MEMORY_DB: [], MEMORY_RUNTIME: [MEMORY_DB],
             MEMORY_WORKER: [MEMORY_DB, MEMORY_RUNTIME]}
    uid = {MEMORY: 1000, MEMORY_DB: 999, MEMORY_RUNTIME: 10001, MEMORY_WORKER: 10001}[name]
    row = {"id": name, "after": after[name], "port": port if name == MEMORY else None,
           "probe": health[name], "image": image, "entrypoint": None, "uid": uid, "gid": uid,
           "argv": [], "env": {}, "mounts": []}
    if name == MEMORY_DB:
        row["env"] = {"POSTGRES_DB": "memory_runtime", "POSTGRES_USER": "memory",
                      "POSTGRES_INITDB_ARGS": "--auth-local=trust --auth-host=scram-sha-256"}
        row["mounts"] = [{"source": "state:mem0plus-runtime-db-data", "target": MEMORY_DB_DATA}]
    elif name == MEMORY:
        row["env"] = {"BUNKER_MEMORY_PROFILE": "production", "BUNKER_MEMORY_BACKEND": "runtime",
                      "BUNKER_MEM0PLUS_RUNTIME_URL": f"http://{MEMORY_RUNTIME_ALIAS}:8080",
                      "BUNKER_MEMORY_HOST": "0.0.0.0", "BUNKER_MEMORY_PORT": str(MEMORY_PROVIDER_PORT)}
    else:
        row["env"] = {"MEMORY_RUNTIME_ENV": "production"}
        if name == MEMORY_WORKER:
            row["argv"] = ["python", "-m", "app.workers.main"]
    return row


def media_library_service(port):
    return {"id": MEDIA_LIBRARY, "after": ["qdrant", "embeddings"], "port": port, "probe": "/health",
            "image": MEDIA_IMAGE, "entrypoint": None, "uid": 10001, "gid": 10001,
            "argv": ["gunicorn", "--bind", "@listen", "--workers", "1", "--threads", "16", "mediaman.api:app"],
            "env": {"MEDIA_PATH": "/media", "MEDIAMAN_DB_PATH": "/data/media.db", "MEDIAMAN_BACKUP_DIR": "/backups",
                    "MEDIAMAN_HEALTH_REQUIRE_QDRANT": "true", "MEDIAMAN_QDRANT_COLLECTION": "media_library",
                    "MEDIAMAN_EMBED_MODEL": "all-minilm", "QDRANT_URL": "@url:qdrant",
                    "OLLAMA_URL": f"http://127.0.0.1:{MEDIA_RELAY_PORT}"},
            "mounts": [{"source": "state:media", "target": "/media"},
                       {"source": "state:mediaman-data", "target": "/data"},
                       {"source": "state:mediaman-backups", "target": "/backups"}]}


def openclaw_service(status_port):
    return {"id": OPENCLAW, "after": [], "port": status_port, "probe": OPENCLAW_PROBE,
            "image": OPENCLAW_IMAGE, "entrypoint": None, "uid": 1000, "gid": 1000,
            "argv": ["node", "/app/openclaw.mjs", "gateway", "--bind", "loopback", "--port", str(OPENCLAW_PORT)],
            "env": {"BUNKER_GEO_TOOLS_ENABLED": "false", "BUNKER_OPENCLAW_INTERNET_ENABLED": "false",
                    "BUNKER_OPENCLAW_REMINDERS_ENABLED": "false", "BUNKER_OPENCLAW_TOOL_PROFILE": "assistant",
                    "OPENCLAW_SKIP_CANVAS_HOST": "1", "OPENCLAW_SKIP_CHANNELS": "1"},
            "mounts": [{"source": "state:openclaw-state", "target": OPENCLAW_STATE}]}


def n8n_engine_service(port, image):
    return {"id": N8N_ENGINE, "after": [], "port": port, "probe": "/healthz/readiness", "image": image,
            "entrypoint": None, "uid": 1000, "gid": 1000, "argv": [],
            "env": {"N8N_HOST": "localhost", "N8N_LISTEN_ADDRESS": "127.0.0.1",
                    "N8N_PORT": "@port", "N8N_PROTOCOL": "http",
                    "GENERIC_TIMEZONE": "Europe/Istanbul", "TZ": "Europe/Istanbul",
                    "N8N_BLOCK_ENV_ACCESS_IN_NODE": "false", "N8N_DIAGNOSTICS_ENABLED": "false",
                    "N8N_TEMPLATES_ENABLED": "false", "N8N_VERSION_NOTIFICATIONS_ENABLED": "false"},
            "mounts": [{"source": "state:n8n-data", "target": "/home/node/.n8n"}]}


def unenrolled_service(name, port, image):
    require(name in UNENROLLED_HEADERS, "not a stock unenrolled source module")
    if name == N8N_BRIDGE:
        return {"id": name, "after": [N8N_ENGINE], "port": port, "probe": "/health/unenrolled",
                "image": image, "entrypoint": "/usr/local/bin/n8n-bridge", "uid": 10001, "gid": 10001,
                "argv": [], "env": {"LISTEN_ADDR": "@listen", "N8N_BASE_URL": "@url:" + N8N_ENGINE,
                                    "N8N_WORKFLOW_MODE": "unenrolled"}, "mounts": []}
    aura = name == AURA
    settings = {"AURA_SOURCE_MODE": "unenrolled"} if aura else {"MCP_CONNECTIONS_FILE": MCP_CONFIG_TARGET}
    return {"id": name, "after": [], "port": port, "probe": "/health/unenrolled" if aura else "/health",
            "image": image, "entrypoint": "/usr/local/bin/aura-bridge" if aura else "/usr/local/bin/mcp-adapter",
            "uid": 10001, "gid": 10001, "argv": [], "env": {"LISTEN_ADDR": "@listen", **settings}, "mounts": []}


def service_ports(row):
    return tuple(port for port in (row["port"], row.get("store_port"),
                                   MEDIA_RELAY_PORT if row["id"] == MEDIA_LIBRARY else None) if port is not None)


def validate_profile(rows, manifest, scope, model):
    required = BASIC if scope == "basic" else FULL
    policy = manifest["activation"]["profiles"][scope]
    allowed = set(manifest["profiles"][scope]["assets"]) | set(manifest["models"][model])
    require(type(rows) is list and len(rows) == len(required), "incomplete service plan")
    seen, ports = set(), set()
    for row in rows:
        require(type(row) is dict and type(row.get("id")) is str and row["id"] in required - seen,
                "unknown or duplicate service")
        name = row["id"]
        full_wiki = scope == "full" and name == WIKI_WORKER
        keys = {"id", "after", "argv", "env", "port", "probe"}
        keys |= {"archives"} if full_wiki else set()
        keys |= {"expand_bytes"} if name in {"console", "vulkan", CODER, "valhalla", "module-geo"} else set()
        keys |= {"coder_job_manifest", "coder_job_config", "workspace_user"} if name == CODER else set()
        keys |= {"store_port", "store"} if name in {ARCHIVARIUS, DATACLERK} else set()
        keys |= {"image", "mounts", "entrypoint", "uid", "gid"} if name not in NATIVE and name != CODER else set()
        require(set(row) == keys, f"invalid {name} service fields")
        after = row["after"]
        require(type(after) is list and all(type(dep) is str and dep in seen for dep in after)
                and len(set(after)) == len(after), f"invalid {name} service order")
        require(name != "console" or "gateway" in after, "Console must follow Gateway")
        port, probe = row["port"], row["probe"]
        require(port is None if name in PORTLESS else type(port) is int and 1024 <= port <= 65535
                and port not in ports, "invalid or overlapping service port")
        require(name not in {"gateway", "console"} or port == policy[name + "_port"], "service port differs from activation policy")
        require(probe == ("scheduled" if full_wiki else "exit-zero") if name == WIKI_WORKER
                else probe == "protocolist-heartbeat" if name == PROTOCOLIST_WORKER
                else probe == memory_service(name)["probe"] if name in MEMORY_SERVICES
                else type(probe) is str and re.fullmatch(r"/[a-zA-Z0-9/_.-]{0,200}", probe) and not probe.startswith("//"),
                "invalid loopback probe URL")
        ports.add(port)
        if name == MEDIA_LIBRARY:
            require(MEDIA_RELAY_PORT not in ports, "overlapping Media Library relay port")
            ports.add(MEDIA_RELAY_PORT)
        if name in {ARCHIVARIUS, DATACLERK}:
            store_port = row["store_port"]
            require(type(store_port) is int and 1024 <= store_port <= 65535 and store_port not in ports,
                    f"invalid or overlapping {name} store port")
            ports.add(store_port)
        args, env = row["argv"], row["env"]
        allowed_env = NATIVE_ENV if name in NATIVE else ENV_KEY
        require(type(args) is list and type(env) is dict
                and all(allowed_env.fullmatch(key) and key != OWNER_ENV for key in env), "invalid service arguments or environment")
        for value in [*args, *env.values()]:
            require(type(value) is str and 0 < len(value) <= 8192 and "\x00" not in value, "invalid service value")
            if value.startswith("@"):
                kind, _, key = value[1:].partition(":")
                require((kind == "asset" and name in NATIVE and key in allowed)
                        or (kind == "model" and name == "vulkan" and key.isascii() and key.isdecimal()
                            and len(key) < 3 and int(key) < len(manifest["models"][model]))
                        or (kind == "url" and key in seen - {"wiki-indexer"})
                        or (kind == "port" and port is not None and value == "@port")
                        or (name in {"piper", "module-geo", ARCHIVARIUS, DATACLERK, MEDIA_LIBRARY,
                                     *UNENROLLED_HEADERS} and value == "@listen")
                        or (name in {ARCHIVARIUS, DATACLERK} and value == "@store-url")
                        or (name in {"vulkan", "gateway", PROTOCOLIST_WORKER} and value == "@selected-model")
                        or (scope == "full" and name == "vulkan" and value == "@vulkan-host")
                        or (scope == "full" and name == "gateway" and value in {"@vulkan-socket", "@installed-owner"})
                        or (name == PROTOCOLIST_WORKER and value == "@protocolist-gateway" and "gateway" in seen)
                        or (kind == "state" and name in NATIVE and ID.fullmatch(key)), "unknown or unsafe service value")
        if "expand_bytes" in row:
            require(type(row["expand_bytes"]) is int and row["expand_bytes"] > 0, "invalid archive expansion budget")
        if name == CODER:
            require({CODER, "coder-job"} <= allowed and "vulkan" in after and row["probe"] == "/health/ready"
                    and not args and not env, "Coder requires the signed package and job image, after selected-model Vulkan")
            require(row["coder_job_manifest"] == CODER_JOB_MANIFEST
                    and type(row["coder_job_config"]) is str and DIGEST.fullmatch(row["coder_job_config"])
                    and row["workspace_user"] == "@installed-owner",
                    "invalid Coder OCI identity or installed workspace owner binding")
        if name == "valhalla":
            require(ROADS in allowed and port == VALHALLA_PORT and probe == "/status"
                    and row["entrypoint"] == "/usr/local/bin/valhalla_service"
                    and args == VALHALLA_COMMAND and not env and row["mounts"] == []
                    and row["expand_bytes"] >= sum(ROUTE_MEMBERS.values()),
                    "Valhalla must serve the selected signed road graph, not build tiles")
        if name == "gateway":
            private_env = {"BUNKER_MODULE_TOKEN_SECRET", "BUNKER_PROTOCOLIST_URL", "BUNKER_OPENCLAW_URL", "BUNKER_LLM_CLIENTS",
                           "BUNKER_INSTALLED_N8N_TOOLS_ENABLED"}
            if scope == "full":
                private_env |= {"BUNKER_FULL_WORKER_FENCE", "BUNKER_LLM_CLIENTS", "BUNKER_MEMORY_URL", "BUNKER_MEMORY_TOKEN"}
            require(private_env.isdisjoint(env),
                    "private Gateway bindings are generated for this run")
            require("qdrant" in after and env.get("QDRANT_URL") == "@url:qdrant"
                    and env.get("QDRANT_COLLECTION") == WIKI_EN_COLLECTION,
                    "Gateway must use the restored English Wiki collection")
            if scope == "full":
                require({MEMORY, MEMORY_WORKER} <= set(after), "Full Gateway must follow the production Memory stack")
                require({service for service, _, _ in STOCK_GATEWAY_ROUTES.values()} <= set(after),
                        "Full Gateway must follow every registered module")
                require(OPENCLAW in after, "Full Gateway must follow the owned offline OpenClaw relay")
                require({PROTOCOLIST_API, "vulkan"} <= set(after) and env.get("LLM_URL") == "http://127.0.0.1:1"
                        and env.get("DEFAULT_AGENT_MODEL") == "@selected-model"
                        and env.get("BUNKER_INFERENCE_ON_DEMAND", "false") == "false"
                        and env.get("BUNKER_LOCAL_LLM_SOCKET") == "@vulkan-socket"
                        and env.get("BUNKER_BOOTSTRAP_USER_ID") == "@installed-owner"
                        and env.get("BUNKER_INSTALLED_CODER_TOOL_ENABLED") == "true",
                        "Full Gateway must route Protocolist to the owned selected Vulkan model")
                require(REGISTRY_ROLE in allowed and CODER in after and env.get("BUNKER_CODER_URL") == "@url:module-coder"
                        and env.get("BUNKER_MODULE_RUNTIME_ENABLED") == "true"
                        and env.get("BUNKER_MODULES_DIR") == "@state:modules",
                        "Full Gateway must register stock modules and the owned Coder API")
                require(WIKI_E5_ROLE in after and {k: v for k, v in env.items()
                        if k.startswith("BUNKER_WIKI_MULTILINGUAL_")} == WIKI_E5_ENV,
                        "Full Gateway must use the exact RC19 E5 generation")
            else:
                require(not any(k.startswith("BUNKER_WIKI_MULTILINGUAL_") for k in env),
                        "Basic must not use a Full Wiki generation")
                require(not {"BUNKER_LOCAL_LLM_SOCKET", "BUNKER_BOOTSTRAP_USER_ID", "BUNKER_INSTALLED_CODER_TOOL_ENABLED"} & env.keys(),
                        "Basic must not admit installed Coder bindings")
        if name not in NATIVE and name != CODER:
            entrypoint = row["entrypoint"]
            require(type(row["image"]) is str and DIGEST.fullmatch(row["image"]) and type(row["mounts"]) is list,
                    "invalid signed OCI image or mounts")
            require(entrypoint is None or (type(entrypoint) is str and entrypoint.startswith("/")
                    and portable(entrypoint[1:])), "invalid OCI entry point")
            require(all(type(row[key]) is int and 0 < row[key] <= 65535 for key in ("uid", "gid")),
                    "OCI process must have a reviewed non-root UID and GID")
            targets = []
            for mount in row["mounts"]:
                require(type(mount) is dict and set(mount) == {"source", "target"} and type(mount["target"]) is str
                        and (re.fullmatch(r"/(?:data|models|config|mnt|var/lib/[a-z0-9-]+|home/node/\.n8n|qdrant/storage)"
                                          r"(?:/[a-zA-Z0-9_.-]+)*", mount["target"])
                             or name == MEDIA_LIBRARY and mount["target"] in {"/media", "/backups"}
                             or name == OPENCLAW and mount["target"] == OPENCLAW_STATE),
                        "invalid OCI mount target")
                target = portable(mount["target"][1:])
                require(not any(target == old or target in old.parents or old in target.parents for old in targets),
                        "overlapping OCI mounts")
                targets.append(target)
                require(type(mount["source"]) is str, "invalid OCI mount source")
                kind, _, key = mount["source"].partition(":")
                require((kind == "asset" and key in allowed) or (kind == "state" and ID.fullmatch(key)),
                        "OCI mount must use selected signed data or owned state")
            if name in COMPONENT_MOUNTS:
                configured = {(m["source"], m["target"]) for m in row["mounts"]}
                require({(f"asset:{role}", target) for role, target in COMPONENT_MOUNTS[name].items()} <= configured,
                        f"{name} must mount its signed Basic data at the tested paths")
        if name == "kiwix":
            mounts = wiki_bindings(manifest["assets"], allowed, scope)
            require(row["entrypoint"] == WIKI_ENTRY and row["probe"] == WIKI_PROBE and not env
                    and row["uid"] == row["gid"] == 65532 and row["mounts"] == mounts
                    and args == ["--port", "@port", *(m["target"] for m in mounts)],
                    "Kiwix must serve exactly its selected read-only offline Wiki archives")
        if name == WIKI_E5_ROLE:
            require(WIKI_E5_WEIGHTS in allowed
                    and manifest["assets"][WIKI_E5_WEIGHTS]["sha256"] == WIKI_E5_SHA
                    and row == wiki_e5_service(port, next(item["image"] for item in rows if item["id"] == "embeddings")),
                    "Full must bind the signed E5 model to its separate CPU-only embedding service")
        if full_wiki:
            require(set(WIKI_FULL_ARCHIVES) | {WIKI_TRANSPORT, WIKI_WORKER} <= allowed
                    and manifest["assets"].get(WIKI_TRANSPORT, {}).get("sha256") == WIKI_TRANSPORT_SHA
                    and row == wiki_full_worker(row["image"]),
                    "Full Wiki requires the pinned Apple transport and both selected top-mini archives")
        if name == "embeddings":
            require("embedding-model" in allowed
                    and manifest["assets"].get("embedding-model", {}).get("sha256") == MINILM_SHA
                    and row == minilm_service(port, row["image"]),
                    "shared embeddings require the pinned CPU-only All-MiniLM service")
        if name == "qdrant":
            require(WIKI_EN_SNAPSHOT in allowed and manifest["assets"][WIKI_EN_SNAPSHOT]["sha256"] == WIKI_EN_SNAPSHOT_SHA
                    and row == qdrant_service(port, row["image"]), "Qdrant must use its signed English Wiki snapshot")
        if name == "module-geo":
            require(GEO_PACKS.keys() | {"geo-public-trust", "geo-ru-addresses"} <= allowed
                    and manifest["assets"]["geo-public-trust"]["sha256"] == GEO_TRUST_SHA
                    and row["expand_bytes"] >= GEO_EXPANDED_BYTES
                    and row == geo_service(port, row["image"], row["expand_bytes"]),
                    "Geo must use its complete signed local content and the owned routing service")
        if name == ARCHIVARIUS:
            require(name in allowed and row == archivarius_service(port, store_port, row["image"]),
                    "Archivarius requires its signed bridge and separate owned store")
        if name == DATACLERK:
            require(name in allowed and row == dataclerk_service(port, store_port, row["image"]),
                    "DataClerk requires its signed bridge, separate owned store, local embeddings and selected-model summaries")
        if name in {PROTOCOLIST_API, PROTOCOLIST_WORKER}:
            require(PROTOCOLIST_MODELS.keys() | {PROTOCOLIST_API} <= allowed
                    and manifest["assets"].get(PROTOCOLIST_API, {}).get("sha256") == PROTOCOLIST_CARRIER_SHA
                    and row == protocolist_service(name, port),
                    "Protocolist requires its locked image, audio models and scoped worker settings")
        if name in MEMORY_SERVICES:
            require(MEMORY_IMAGES.keys() <= allowed and row == memory_service(name, port),
                    "Memory requires the reviewed production provider, private database, API and worker")
        if name == MEDIA_LIBRARY:
            require({MEDIA_LIBRARY, MEDIA_TRANSPORT} <= allowed
                    and manifest["assets"].get(MEDIA_LIBRARY, {}).get("sha256") == MEDIA_CARRIER_SHA
                    and manifest["assets"].get(MEDIA_TRANSPORT, {}).get("sha256") == MEDIA_TRANSPORT_SHA
                    and row == media_library_service(port),
                    "Media Library requires its locked image, Apple relay and owned read-only media")
        if name == OPENCLAW:
            require({OPENCLAW, OPENCLAW_TRANSPORT} <= allowed
                    and manifest["assets"].get(OPENCLAW, {}).get("sha256") == OPENCLAW_CARRIER_SHA
                    and manifest["assets"].get(OPENCLAW_TRANSPORT, {}).get("sha256") == OPENCLAW_TRANSPORT_SHA
                    and row == openclaw_service(port),
                    "OpenClaw requires its locked image, Apple relay and dedicated offline state")
        if name == N8N_ENGINE:
            require(name in allowed and row == n8n_engine_service(port, row["image"]),
                    "n8n engine requires its signed image and run-local loopback binding")
        if name in UNENROLLED_HEADERS:
            require(name in allowed and row == unenrolled_service(name, port, row["image"]),
                    f"{name} must use the exact stock unenrolled binding")
        require("QDRANT_API_KEY" not in env and "QDRANT__SERVICE__API_KEY" not in env,
                "Qdrant credentials are generated for the isolated run")
        seen.add(name)
    require(seen == required, "service coverage mismatch")
    if scope == "full":
        args = next(row["argv"] for row in rows if row["id"] == "vulkan")
        require(exact_option(args, "--alias", ("-a",), "@selected-model")
                and exact_option(args, "--host", (), "@vulkan-host"),
                "Full Vulkan must advertise the accepted model identity to Coder")
        require(exact_option(args, "--model", ("-m",), "@model:0")
                and exact_option(args, "--ctx-size", ("-c",), str(PROTOCOLIST_CONTEXT))
                and exact_option(args, "--parallel", ("-np",), "1"),
                "Full Vulkan needs the selected model and a single 20992-token slot for Protocolist")
    return rows


def unpack(source, destination, prefix, budget, deadline):
    destination.mkdir(mode=0o700)
    seen, links, total = set(), {}, 0
    with tarfile.open(source, "r|*") as archive:
        for entry in archive:
            require(time.monotonic() < deadline, "native archive expansion timed out")
            name = portable(entry.name.rstrip("/"))
            require(name.parts[0] == prefix and name not in seen and len(seen) < 200_000
                    and (entry.isfile() or entry.isdir() or entry.issym()) and not entry.issparse(), "unsafe native archive member")
            seen.add(name)
            path = destination.joinpath(*name.parts)
            if entry.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            if entry.issym():
                target = PurePosixPath(entry.linkname)
                require(not target.is_absolute() and target.parts and "\\" not in entry.linkname, "unsafe native archive symlink")
                depth = len(name.parent.parts)
                for part in target.parts:
                    depth += -1 if part == ".." else 1
                    require(depth >= 1, "native archive symlink escapes its payload")
                links[path] = entry.linkname
                continue
            total += entry.size
            require(total <= budget, "native archive exceeds signed expansion budget")
            with archive.extractfile(entry) as src, path.open("xb") as dst:
                shutil.copyfileobj(src, dst, 1 << 20)
            path.chmod(0o700 if entry.mode & stat.S_IXUSR else 0o600)
    for path, target in links.items():
        path.symlink_to(target)
    root = (destination / prefix).resolve(strict=True)
    for path in links:
        require(path.resolve(strict=True).is_relative_to(root), "native archive symlink escapes its payload")


def unpack_valhalla(source, target, budget, deadline):
    require(budget >= sum(ROUTE_MEMBERS.values()), "road graph exceeds signed expansion budget")
    target.mkdir(mode=0o700)
    found = False
    with tarfile.open(source, "r|*") as archive:
        for entry in archive:
            require(time.monotonic() < deadline, "road graph preparation timed out")
            if entry.name != ROUTE_ENVELOPE:
                continue
            require(not found and entry.isfile() and not entry.issparse()
                    and entry.size == ROUTE_ENVELOPE_BYTES, "invalid signed routing envelope")
            found = True
            seen = set()
            with archive.extractfile(entry) as envelope, tarfile.open(fileobj=envelope, mode="r|") as graph:
                for member in graph:
                    name = member.name
                    require(name in ROUTE_MEMBERS.keys() - seen and member.isfile() and not member.issparse()
                            and member.size == ROUTE_MEMBERS[name], "unexpected member in signed routing envelope")
                    seen.add(name)
                    with graph.extractfile(member) as src, (target / name).open("xb") as dst:
                        for block in iter(lambda: src.read(1 << 20), b""):
                            require(time.monotonic() < deadline, "road graph preparation timed out")
                            dst.write(block)
            require(seen == ROUTE_MEMBERS.keys(), "incomplete signed routing envelope")
    require(found, "signed road package has no routing envelope")
    metadata = read_json(target / "metadata.json", limit=4096)
    config = read_json(target / "valhalla.json", limit=16384)
    require(metadata.get("schema_version") == "bunker.geo.routing/v1"
            and metadata.get("engine") == "valhalla" and metadata.get("profiles") == ["car"]
            and config.get("mjolnir", {}).get("tile_extract") == "/custom_files/valhalla_tiles.tar"
            and config.get("httpd", {}).get("service", {}).get("listen") == "tcp://*:8002",
            "signed Valhalla configuration does not match the offline runtime")
    # Keep the signed package untouched; only bind the owned runtime copy.
    config["httpd"]["service"]["listen"] = f"tcp://127.0.0.1:{VALHALLA_PORT}"
    (target / "valhalla.json").write_text(json.dumps(config) + "\n", encoding="utf-8")


@contextmanager
def local_image_archive(source, role, image, scratch, deadline):
    with tarfile.open(source, "r:") as archive:
        try:
            index_member = archive.getmember("index.json")
        except KeyError:
            yield source
            return
        require(index_member.isfile() and index_member.size <= 1 << 20, "invalid OCI archive index")
        with archive.extractfile(index_member) as stream:
            index = json.load(stream, object_pairs_hook=unique)
        heads = index.get("manifests")
        if type(heads) is not list or len(heads) != 1 or type(heads[0]) is not dict:
            yield source
            return
        descriptor = heads[0]
        annotations = descriptor.get("annotations", {})
        name = annotations.get("org.opencontainers.image.ref.name", "")
        _, separator, named_digest = name.rpartition("@")
        if not separator or named_digest == descriptor.get("digest"):
            yield source
            return
        require(ID.fullmatch(role) and DIGEST.fullmatch(named_digest)
                and DIGEST.fullmatch(descriptor.get("digest", "")), "invalid digest-bearing OCI archive alias")
        path = "blobs/sha256/" + descriptor["digest"][7:]
        manifest_member = archive.getmember(path)
        require(manifest_member.isfile() and 0 < manifest_member.size == descriptor.get("size") <= 1 << 20,
                "invalid OCI manifest in the signed carrier")
        with archive.extractfile(manifest_member) as stream:
            manifest = stream.read()
        require(hashlib.sha256(manifest).hexdigest() == descriptor["digest"][7:]
                and json.loads(manifest, object_pairs_hook=unique)["config"]["digest"] == image,
                "OCI carrier does not contain its pinned image")

        # A saved registry reference may carry the registry digest, not the
        # exported OCI manifest digest. Change only that alias in scratch.
        annotations["org.opencontainers.image.ref.name"] = f"localhost/bunker-rc19-{role}:offline"
        index_bytes = json.dumps(index).encode("utf-8")
        seen = set()
        with tempfile.NamedTemporaryFile(prefix=role + "-local-", suffix=".tar", dir=scratch) as staged:
            with tarfile.open(fileobj=staged, mode="w:") as out:
                for member in archive:
                    require(time.monotonic() < deadline, "local OCI staging timed out")
                    name = member.name.rstrip("/")
                    require(name not in seen and not member.issparse(), "duplicate or sparse OCI carrier member")
                    seen.add(name)
                    if name in {"blobs", "blobs/sha256"} and member.isdir():
                        out.addfile(member)
                        continue
                    require(member.isfile() and (name in {"oci-layout", "index.json"}
                            or re.fullmatch(r"blobs/sha256/[0-9a-f]{64}", name)), "unsafe OCI carrier member")
                    if name == "index.json":
                        fixed = tarfile.TarInfo(name)
                        fixed.size = len(index_bytes)
                        out.addfile(fixed, BytesIO(index_bytes))
                    else:
                        with archive.extractfile(member) as content:
                            out.addfile(member, content)
            staged.flush()
            yield Path(staged.name)


def unpack_geo_pack(source, target, pack_id, version, expected_bytes, deadline):
    seen, expanded = set(), 0
    with tarfile.open(source, "r|*") as archive:
        for member in archive:
            require(time.monotonic() < deadline, "Geo pack preparation timed out")
            name = portable(member.name.rstrip("/"))
            require(name.parts[:2] == (pack_id, version) and name not in seen and len(seen) < 1000
                    and not member.issparse(), "unexpected path or duplicate Geo pack member")
            seen.add(name)
            path = target.joinpath(*name.parts)
            if member.isdir():
                path.mkdir(mode=0o700, parents=True, exist_ok=True)
                continue
            require(member.isfile() and len(name.parts) > 2, "unsupported Geo pack member")
            expanded += member.size
            require(expanded <= expected_bytes, "Geo pack exceeds its signed expansion allowance")
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with archive.extractfile(member) as src, path.open("xb") as dst:
                for block in iter(lambda: src.read(1 << 20), b""):
                    require(time.monotonic() < deadline, "Geo pack preparation timed out")
                    dst.write(block)
    pack = target / pack_id / version
    require(expanded == expected_bytes and all((pack / leaf).is_file() for leaf in ("manifest.json", "manifest.sig")),
            "incomplete signed Geo pack")
    return pack


def free_port(port):
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", port))
        sock.listen(1)


def wait_for_stopped_ports(ports, deadline):
    while True:
        busy = []
        for port in ports:
            try:
                free_port(port)
            except OSError as err:
                if err.errno != errno.EADDRINUSE:
                    raise
                busy.append(port)
        if not busy:
            return
        remaining = deadline - time.monotonic()
        require(remaining > 0, "owned ports did not clear after stop: " + ", ".join(map(str, busy)))
        # A stopped listener can still prevent a bind while its connections are in TIME_WAIT.
        time.sleep(min(0.25, remaining))


def check_host_baseline(path):
    with tarfile.open(path, "r:") as archive:
        def metadata(name):
            entry = archive.getmember("host-packages/" + name)
            require(entry.isfile() and 0 < entry.size <= 16_384, "invalid signed host-package metadata")
            with archive.extractfile(entry) as stream:
                return stream.read().decode("ascii")

        platform, version, architecture, snapshot = metadata("platform.tsv").strip().split("\t")
        require((platform, version, architecture) == ("ubuntu", "26.04", "amd64")
                and re.fullmatch(r"[0-9]{8}T[0-9]{6}Z", snapshot), "wrong signed host-package target")
        expected = {}
        for line in metadata("roots.lock").splitlines():
            name, sep, version_pin = line.partition("=")
            require(sep and name in HOST_ROOTS - set(expected) and re.fullmatch(r"[0-9A-Za-z.+:~_-]+", version_pin),
                    "invalid signed host-package lock")
            expected[name] = version_pin
        require(set(expected) == HOST_ROOTS, "incomplete signed host-package lock")
    release = Path("/etc/os-release").read_text().splitlines()
    require("ID=ubuntu" in release and ('VERSION_ID="26.04"' in release or "VERSION_ID=26.04" in release),
            "expected the pinned Ubuntu host baseline")
    for package, version_pin in expected.items():
        result = subprocess.run(["/usr/bin/dpkg-query", "-W", "-f=${db:Status-Abbrev}\t${Version}", package],
                                env={"LC_ALL": "C", "PATH": "/usr/bin:/bin"}, stdin=subprocess.DEVNULL,
                                capture_output=True, text=True, timeout=5, check=False)
        require(result.returncode == 0 and result.stdout == f"ii \t{version_pin}",
                f"host package differs from the signed prerequisite: {package}")


def probe(row, deadline, alive, special, *, status=200, headers=None, fields=None, request_headers=None):
    while time.monotonic() < deadline:
        if row["probe"] in {"exit-zero", "protocolist-heartbeat", *MEMORY_PRIVATE_PROBES}:
            if special(row):
                return
            time.sleep(0.25)
            continue
        require(alive(), f"{row['id']} exited before readiness")
        client = http.client.HTTPConnection("127.0.0.1", row["port"], timeout=2)
        try:
            client.request("GET", row["probe"], headers=request_headers or {})
            response = client.getresponse()
            if response.status == status:
                require(all(response.headers.get_all(key) == [value] for key, value in (headers or {}).items()),
                        f"{row['id']} did not prove its expected readiness state")
                if fields:
                    body = response.read(16_385)
                    require(len(body) <= 16_384, f"{row['id']} readiness response was too large")
                    document = json.loads(body)
                    require(type(document) is dict and all(document.get(key) == value for key, value in fields.items()),
                            f"{row['id']} did not prove its expected readiness fields")
                require(alive(), f"{row['id']} exited during readiness")
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            client.close()
        time.sleep(0.25)
    raise ValueError(f"{row['id']} readiness timed out")


def proc_fields(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[0], int(fields[2]), int(fields[19])
    except (FileNotFoundError, ProcessLookupError):
        return None


def owned_proc(pid, token):
    try:
        raw = Path(f"/proc/{pid}/environ").read_bytes()
    except (FileNotFoundError, ProcessLookupError, PermissionError):
        return False
    return f"{OWNER_ENV}={token}".encode() in raw.split(b"\0")


def stop_pid(pid, ticks, token, timeout_ms=10_000):
    try:
        descriptor = os.pidfd_open(pid)
    except ProcessLookupError:
        return
    try:
        fields = proc_fields(pid)
        if fields is None or fields[0] == "Z":
            return
        require(fields[2] == ticks and owned_proc(pid, token), "native PID no longer proves ownership")
        try:
            signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        except ProcessLookupError:
            return
        wait = select.poll()
        wait.register(descriptor, select.POLLIN)
        require(wait.poll(timeout_ms), "native service did not stop; leave it for recovery")
    finally:
        os.close(descriptor)


def stop_native(entry, token, timeout_ms=10_000):
    leader = entry.get("pid")
    candidates = []
    for path in Path("/proc").iterdir():
        if not path.name.isascii() or not path.name.isdecimal():
            continue
        pid = int(path.name)
        fields = proc_fields(pid)
        if fields is None or fields[0] == "Z":
            continue
        belongs = owned_proc(pid, token)
        if leader is not None and (pid == leader or fields[1] == leader) and not belongs:
            raise ValueError("native process group has an unproven owner")
        if belongs:
            candidates.append((pid, fields[2]))
    for pid, ticks in sorted(candidates, key=lambda item: item[0] == leader):
        stop_pid(pid, ticks, token, timeout_ms)
    for path in Path("/proc").iterdir():
        if path.name.isascii() and path.name.isdecimal():
            pid = int(path.name)
            fields = proc_fields(pid)
            require(fields is None or fields[0] == "Z" or not (
                (leader is not None and fields[1] == leader) or owned_proc(pid, token)
            ), "native process remains after stop")


def openclaw_gateway_peer(pid, ticks, token, client, server, *, proc=Path("/proc")):
    require(server[0] == client[0] == "127.0.0.1", "OpenClaw Gateway peer must use loopback")
    root = proc / str(pid)
    # Linux can accept an IPv4 loopback request on Go's IPv6 wildcard socket.
    tables = (("tcp", "0100007F"), ("tcp6", "0000000000000000FFFF00000100007F"))
    end = time.monotonic() + 1
    while time.monotonic() < end:
        fields = proc_fields(pid)
        require(fields is not None and fields[0] != "Z" and fields[2] == ticks and owned_proc(pid, token),
                "OpenClaw Gateway peer lost process ownership")
        inodes = set()
        for table, loopback in tables:
            try:
                lines = (root / "net" / table).read_text().splitlines()[1:]
            except FileNotFoundError:
                if table == "tcp6":
                    continue
                raise
            endpoint = [f"{loopback}:{server[1]:04X}", f"{loopback}:{client[1]:04X}", "01"]
            inodes.update(f"socket:[{row[9]}]" for row in map(str.split, lines)
                          if len(row) > 9 and row[1:4] == endpoint and row[9] != "0")
        for descriptor in (root / "fd").iterdir() if inodes else ():
            try:
                if os.readlink(descriptor) in inodes:
                    return
            except FileNotFoundError:
                continue
        time.sleep(0.02)
    raise ValueError("OpenClaw model socket was not accepted by its owned Gateway")


class OpenClawStatusServer(HTTPServer):
    timeout = 0.25

    def get_request(self):
        request, address = super().get_request()
        request.settimeout(0.5)
        return request, address


class OpenClawStatusHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != OPENCLAW_PROBE:
            self.send_response_only(404)
        else:
            self.send_response_only(200 if self.server.ready() else 503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *_):
        pass


def owned_state_dir(path):
    require(path.resolve(strict=True) == path and path.is_dir()
            and path.stat().st_uid == os.geteuid() and stat.S_IMODE(path.stat().st_mode) == 0o700,
            "expected owned and private installation state")
    return path


def basic_resume_state(runtime, identity, journal):
    require(identity["scope"] == "basic", "invalid Basic resume generation")
    return resume_state_root(runtime, identity, journal)


def resume_state_root(runtime, identity, journal, *, verify_completion=True):
    origin = journal.get("state_run_id")
    previous = journal.get("resumed_from")
    full = identity["scope"] == "full"
    expected = FULL | {CODER + "-worker", ARCHIVARIUS_STORE, DATACLERK_STORE, MEDIA_RELAY,
                       OPENCLAW_RELAY, PROTOCOLIST_FENCE} if full else BASIC
    require(isinstance(origin, str) and BASIC_RUN_ID.fullmatch(origin)
            and isinstance(previous, str) and BASIC_RUN_ID.fullmatch(previous)
            and runtime.name not in {origin, previous}, "invalid resume generation")
    for name in {origin, previous}:
        root = owned_state_dir(runtime.parent / name)
        require(not any((root / path).is_symlink() for path in ("activation.json", JOURNAL)),
                "resume predecessor has a symlinked receipt")
        activation = read_json(root / "activation.json")
        require(activation.get("identity") == identity | {"run_id": name}
                and activation.get("phase") == "stopped" and activation.get("first_failure") is None
                and activation.get("state_run_id", name) == origin,
                "resume predecessor does not identify this stopped installation")
        stopped = read_json(root / JOURNAL)
        entries = stopped.get("entries")
        require(stopped.get("identity") == activation["identity"] and type(entries) is list
                and len(entries) == len(expected) and {entry["id"] for entry in entries} == expected
                and all(entry.get("stopped") is True for entry in entries),
                "resume predecessor has unverified stopped services")
    claim_path = runtime.parent / previous / "resume-child.json"
    require(not claim_path.is_symlink(), "state reservation is a symlink")
    claim = read_json(claim_path)
    require(claim == {"identity": identity}, "state is not reserved for this generation")
    state = owned_state_dir(runtime.parent / origin / "state")
    gateway = owned_state_dir(state / "gateway")
    owned_state_dir(state / "qdrant" / "storage")
    for name in ("auth-db", "channels-db"):
        db = gateway / name
        require(db.is_file() and not db.is_symlink() and db.stat().st_uid == os.geteuid()
                and stat.S_IMODE(db.stat().st_mode) == 0o600 and db.stat().st_size > 0,
                f"resume requires the original Gateway {name}")
    if full and verify_completion:
        completion = runtime.parent / previous / "full-storage.json"
        require(not completion.is_symlink() and read_json(completion) == full_storage_identity(state),
                "Full persistent storage differs from its clean stop")
        oci = runtime.parent / previous / "full-oci.json"
        require(not oci.is_symlink() and read_json(oci) == full_oci_identity(state.parent),
                "Full OCI storage differs from its clean stop")
    return state


def full_storage_identity(state):
    # As in Apple's DesktopState, bind the installation to its actual storage,
    # not just to the directory names in the previous generation's receipt.
    paths = [state, *(state / name for name in sorted(FULL | {ARCHIVARIUS_STORE, DATACLERK_STORE})),
             state / "gateway/modules", state / "qdrant/storage", state / "module-coder/workspace",
             state / "module-geo/content", state / "valhalla/graph"]
    result = {}
    for path in paths:
        info = owned_state_dir(path).stat()
        result[str(path.relative_to(state))] = [info.st_dev, info.st_ino]
    for name in ("auth-db", "channels-db", "full-installation.json"):
        path = state / "gateway" / name if name != "full-installation.json" else state / name
        info = path.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size > 0, "invalid Full persistent file")
        result[str(path.relative_to(state))] = [info.st_dev, info.st_ino]
    # Do not silently resume against a changed checkpoint or installation key.
    for path in (state / "full-installation.json", state / "module-geo/content/generation.json",
                 *(state / WIKI_WORKER / lang / "checkpoint.json" for lang in ("ru", "zh"))):
        if os.path.lexists(path):
            require(path.resolve(strict=True) == path and path.is_file(), "invalid retained installation record")
            with path.open("rb") as stream:
                raw = stream.read((1 << 20) + 1)
            require(len(raw) <= 1 << 20, "retained installation record exceeds its bound")
            result[str(path.relative_to(state)) + ":sha256"] = hashlib.sha256(raw).hexdigest()
    return result


def oci_storage_driver(store, scope):
    # Full's main store shares image layers instead of copying each container root.
    # Keep the qualified Basic and dedicated Coder/Wiki store behavior unchanged.
    require(scope in {"basic", "full"} and store in {"oci", OPENCLAW_STORE, *SYSTEMD_OCI_STORES},
            "unknown private OCI storage policy")
    return "overlay" if store == OPENCLAW_STORE or (scope == "full" and store == "oci") else "vfs"


def full_oci_identity(root):
    # Podman stores an absolute runtime configuration in each private SQLite
    # database. Reuse those exact paths and refuse a replacement store.
    temp = root / "xdg-run/libpod/tmp"
    info = temp.lstat()
    require(temp.resolve(strict=True) == temp and stat.S_ISDIR(info.st_mode)
            and info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o022 == 0,
            "invalid retained Podman temporary directory")
    result = {"tmp": [info.st_dev, info.st_ino], "stores": {}}
    for store in sorted({"oci", OPENCLAW_STORE, *SYSTEMD_OCI_STORES}):
        graph = owned_state_dir(root / store)
        run = owned_state_dir(root / (store + "-run"))
        db = graph / "db.sql"
        info = db.lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) & 0o022 == 0,
                "retained Podman state database is not private")
        wal = db.with_name("db.sql-wal")
        require(not os.path.lexists(wal) or (not wal.is_symlink() and wal.stat().st_size == 0),
                "retained Podman database is not checkpointed")
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as connection:
            rows = connection.execute("SELECT StaticDir,TmpDir,GraphRoot,RunRoot,GraphDriver,VolumeDir FROM DBConfig").fetchall()
        expected = (str(graph / "libpod"), str(temp), str(graph), str(run),
                    oci_storage_driver(store, "full"), str(graph / "volumes"))
        require(rows == [expected], "retained Podman database paths differ from the installation")
        result["stores"][store] = {"graph": [graph.stat().st_dev, graph.stat().st_ino],
                                    "run": [run.stat().st_dev, run.stat().st_ino],
                                    "database": [info.st_dev, info.st_ino]}
    return result


class Driver:
    def __init__(self, runtime, prepared, manifest, identity, netns, *, resume_state=None):
        self.root, self.prepared, self.manifest, self.netns = runtime, prepared, manifest, netns
        self.state_root = resume_state if resume_state is not None else runtime / "state"
        self.resuming = resume_state is not None
        self.full_resume = self.resuming and identity["scope"] == "full"
        self.storage_root = self.state_root.parent if self.full_resume else runtime
        self.state = {"identity": identity, "namespace": netns, "token": secrets.token_hex(16), "entries": []}
        self.installed_owner = "usr_" + secrets.token_hex(16) if identity["scope"] == "full" else None
        self.chat_socket = (runtime / "tmp" / "chat.sock" if self.full_resume
                            else self.state_root / "vulkan" / "chat.sock")
        self.env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8", "HOME": str(runtime / "home"),
                    "XDG_RUNTIME_DIR": str(runtime / "xdg-run"), "XDG_CONFIG_HOME": str(runtime / "xdg-config"),
                    "XDG_DATA_HOME": str(runtime / "xdg-data"), "TMPDIR": str(runtime / "tmp")}
        self.deadline = time.monotonic() + manifest["activation"]["profiles"][identity["scope"]]["timeout_seconds"]
        self.n8n_mode = "unenrolled"
        self.n8n_enrollment = None

    def engine_prefix(self, store):
        require(store in {"oci", OPENCLAW_STORE} or store in SYSTEMD_OCI_STORES, "unknown private OCI store")
        command = [PODMAN, "--remote=false", "--root", str(self.storage_root / store), "--runroot", str(self.storage_root / (store + "-run")),
                   "--storage-driver=" + oci_storage_driver(store, self.state["identity"]["scope"]),
                   "--cgroup-manager=" + ("systemd" if store in SYSTEMD_OCI_STORES else "cgroupfs"),
                   "--events-backend=file"]
        if self.full_resume:
            # Podman records TmpDir alongside GraphRoot and RunRoot in DBConfig.
            # Keep that directory with the original store, not the new run.
            command.extend(("--tmpdir", str(self.storage_root / "xdg-run/libpod/tmp")))
        config = self.storage_root / "memory-networks"
        if store == "oci" and config.is_dir():
            command.extend(("--network-config-dir", str(config)))
        return command

    def systemd_podman_env(self):
        manager_bus = Path("/run/user") / str(os.getuid()) / "bus"
        require(manager_bus.resolve() == manager_bus and manager_bus.is_socket()
                and manager_bus.stat().st_uid == os.getuid(),
                "isolated Podman requires the current user's systemd bus")
        # Only Podman needs the user manager; the job does not receive this socket.
        return self.env | {"DBUS_SESSION_BUS_ADDRESS": "unix:path=" + str(manager_bus)}

    def coder_podman_env(self):
        return self.systemd_podman_env()

    def engine_env(self, store):
        if store == OPENCLAW_STORE:
            return self.systemd_podman_env() | {"TMPDIR": str(self.root / OPENCLAW_SCRATCH)}
        env = dict(self.systemd_podman_env() if store in SYSTEMD_OCI_STORES else self.env)
        config = self.storage_root / "memory-containers.conf"
        if store == "oci" and config.is_file():
            # Aardvark starts in a user scope even though this store uses cgroupfs.
            env = self.systemd_podman_env()
            env["CONTAINERS_CONF_OVERRIDE"] = str(config)
        return env

    def engine(self, *args, allowed=(0,), log=None, stderr_log=None, store="oci", process_env=None, timeout=None):
        require(namespace() == self.netns, "network namespace changed")
        command = [*self.engine_prefix(store), *args]
        try:
            env = self.engine_env(store) | (process_env or {})
            result = subprocess.run(command, cwd=self.root, env=env, stdin=subprocess.DEVNULL,
                                    stdout=log if log is not None else subprocess.PIPE,
                                    stderr=stderr_log if stderr_log is not None else log if log is not None else subprocess.PIPE,
                                    text=True, timeout=timeout if timeout is not None else max(1, self.deadline - time.monotonic()),
                                    check=False)
        except subprocess.TimeoutExpired as err:
            raise ValueError(f"rootless Podman {args[0]} timed out") from err
        require(result.returncode in allowed, f"rootless Podman {args[0]} failed (exit {result.returncode})")
        return result

    def assert_full_stores_idle(self):
        for store in sorted({"oci", OPENCLAW_STORE, *SYSTEMD_OCI_STORES}):
            owned_state_dir(self.storage_root / store)
            owned_state_dir(self.storage_root / (store + "-run"))
            require(not self.engine("ps", "--format", "{{.ID}}", store=store).stdout.strip(),
                    "Full lifecycle requires an inactive owned OCI store")

    def prepare_resume_podman_runtime(self):
        require(self.full_resume, "only a resumed Full needs a new Podman pause directory")
        # --tmpdir preserves the database pin, but rootless Podman separately
        # creates pause.pid under the new XDG_RUNTIME_DIR. Make that private
        # parent once before the first Podman command in the new generation.
        xdg = owned_state_dir(Path(self.env["XDG_RUNTIME_DIR"]))
        libpod = xdg / "libpod"
        libpod.mkdir(mode=0o700)
        (libpod / "tmp").mkdir(mode=0o700)

    def asset(self, key):
        return self.prepared / portable(self.manifest["assets"][key]["path"])

    def expand(self, value, row, ports):
        if not value.startswith("@"):
            return value
        if value == "@selected-model":
            return self.state["identity"]["model"]
        if value in {"@vulkan-host", "@vulkan-socket", "@installed-owner"}:
            require(self.installed_owner is not None, "installed inference bindings require Full")
            if value == "@installed-owner":
                return self.installed_owner
            endpoint = str(self.chat_socket)
            require("," not in endpoint and len(os.fsencode(endpoint)) <= 107, "use a short private Full runtime path for the native model socket")
            return ("127.0.0.1," + endpoint) if value == "@vulkan-host" else endpoint
        if value == "@protocolist-gateway":
            return f"http://127.0.0.1:{ports['gateway']}" + PROTOCOLIST_COMPLETIONS
        kind, _, key = value[1:].partition(":")
        if kind == "asset":
            return str(self.asset(key))
        if kind == "model":
            return str(self.asset(self.manifest["models"][self.state["identity"]["model"]][int(key)]))
        if kind in {"url", "openai"}:
            return f"http://127.0.0.1:{ports[key]}" + ("/v1" if kind == "openai" else "")
        if kind == "store-url":
            return f"http://127.0.0.1:{row['store_port']}"
        if kind == "port":
            return str(row["port"])
        if kind == "listen":
            return f"127.0.0.1:{row['port']}"
        target = self.state_root / row["id"] / key
        if self.resuming:
            require(not target.is_symlink(), "resumed state path is a symlink")
        return str(target)

    def prepare(self, rows):
        require(not (self.root / JOURNAL).exists(), "driver journal already exists")
        full = self.state["identity"]["scope"] == "full"
        if full:
            self.state["mount_namespace"] = full_mount_identity(self.root, fresh=True)
        check_host_baseline(self.asset("host-packages"))
        for row in rows:
            for port in service_ports(row):
                free_port(port)
            if row["id"] not in NATIVE and row["id"] != CODER:
                for mount in row["mounts"]:
                    if mount["source"].startswith("asset:"):
                        require("," not in str(self.asset(mount["source"].split(":", 1)[1])), "unsupported OCI mount path")
        require("," not in str(self.root), "unsupported OCI runtime path")
        require(all(os.access(tool, os.X_OK) for tool in (PODMAN, NODE)), "required native Node or rootless Podman is missing")
        write_journal(self.root, self.state)
        for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
            if not (full and key == "XDG_RUNTIME_DIR"):
                Path(self.env[key]).mkdir(mode=0o700)
        for directory in ("logs", "native"):
            (self.root / directory).mkdir(mode=0o700)
        if not self.resuming:
            self.state_root.mkdir(mode=0o700)
        for row in rows:
            folder = self.state_root / row["id"]
            if self.resuming:
                owned_state_dir(folder)
            else:
                folder.mkdir(mode=0o700)
        if self.state["identity"]["scope"] == "full":
            self.prepare_module_registry({row["id"]: row["port"] for row in rows})
            self.prepare_openclaw_store()
        if self.full_resume:
            (self.root / "private-grants").mkdir(mode=0o700)
            self.prepare_resume_podman_runtime()
            self.assert_full_stores_idle()
        rootless = self.engine("info", "--format", "{{.Host.Security.Rootless}}")
        require(rootless.stdout.strip() == "true", "refusing non-rootless OCI engine")
        for row in rows:
            name = row["id"]
            require(time.monotonic() < self.deadline, "activation preparation timed out")
            if name in NATIVE:
                role, prefix, entry = NATIVE[name]
                target = self.root / "native" / name
                if prefix:
                    unpack(self.asset(role), target, prefix, row["expand_bytes"], self.deadline)
                    require((target / prefix / entry).is_file(), f"{name} archive misses its entry point")
                else:
                    shutil.copyfile(self.asset(role), target)
                    target.chmod(0o700)
            elif name == CODER:
                self.prepare_coder(row)
            else:
                if name == "valhalla":
                    if self.full_resume:
                        owned_state_dir(self.state_root / name / "graph")
                    else:
                        unpack_valhalla(self.asset(ROADS), self.state_root / name / "graph",
                                        row["expand_bytes"], self.deadline)
                store = "wiki-oci" if name == WIKI_WORKER and row["probe"] == "scheduled" else "oci"
                if name == OPENCLAW:
                    store = OPENCLAW_STORE
                if not self.full_resume and name not in {WIKI_E5_ROLE, PROTOCOLIST_WORKER, MEMORY_WORKER}:
                    self.load_service_image(name, self.asset(name), row["image"], store=store)
                info = self.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", row["image"], store=store)
                require(info.stdout.split() in ([row["image"], "linux", "amd64"], [row["image"][7:], "linux", "amd64"]),
                        f"{name} OCI image does not match signed Linux AMD64 config digest")
                if name == OPENCLAW:
                    revision = self.engine("image", "inspect", "--format",
                                           '{{index .Config.Labels "org.opencontainers.image.revision"}}', row["image"], store=store)
                    require(revision.stdout.strip() == OPENCLAW_REVISION, "OpenClaw image differs from signed Apple source")
                if name == "module-geo" and not self.full_resume:
                    self.prepare_geo(row)
                elif name == MCP_ADAPTER and not self.full_resume:
                    self.prepare_unenrolled_mcp()
                elif name == N8N_BRIDGE and not self.full_resume:
                    self.prepare_unenrolled_n8n()

    def installation_credentials(self):
        path = self.state_root / "full-installation.json"
        selection = {key: value for key, value in self.state["identity"].items() if key != "run_id"}
        fields = ("module_secret", "qdrant_key", "memory_db_password", "n8n_key", "openclaw_gateway_token",
                  "archivarius_admin", "dataclerk_admin")
        if self.full_resume:
            info = path.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                    and stat.S_IMODE(info.st_mode) == 0o600, "Full installation credentials are not private")
            record = read_json(path)
            require(record.get("selection") == selection and set(record) == {"selection", "owner", *fields}
                    and re.fullmatch(r"usr_[0-9a-f]{32}", record.get("owner", ""))
                    and all(re.fullmatch(r"[0-9a-f]{64}", record.get(key, "")) for key in fields),
                    "Full installation credentials or selection changed")
        else:
            record = {"selection": selection, "owner": self.installed_owner,
                      **{key: secrets.token_hex(32) for key in fields}}
            with os.fdopen(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600), "w") as output:
                json.dump(record, output, sort_keys=True)
                output.flush()
                os.fsync(output.fileno())
        self.installed_owner = record["owner"]
        for key in fields:
            setattr(self, key, record[key])

    def prepare_memory_network(self):
        # Only the token-authenticated provider has a published port on Full's loopback.
        networks = self.storage_root / "memory-networks"
        config = self.storage_root / "memory-containers.conf"
        # The outer loopback-only namespace has no uplink for pasta to infer.
        expected = '[network]\nnetwork_backend = "netavark"\ndefault_rootless_network_cmd = "slirp4netns"\n'
        if self.full_resume:
            owned_state_dir(networks)
            require(not config.is_symlink() and config.read_text(encoding="ascii") == expected,
                    "retained Memory network configuration changed")
        else:
            networks.mkdir(mode=0o700)
            with config.open("x", encoding="ascii") as output:
                output.write(expected)
        token = self.state["token"]
        self.memory_network = f"rc19-{token}-memory"
        if not hasattr(self, "memory_db_password"):
            self.memory_db_password = secrets.token_hex(32)
        self.engine("network", "create", "--driver=bridge", "--internal", "--label", f"{OWNER}={token}",
                    self.memory_network)
        network, = json.loads(self.engine("network", "inspect", self.memory_network).stdout)
        require(network["name"] == self.memory_network and network["driver"] == "bridge"
                and network["internal"] is True and network["dns_enabled"] is True
                and network["labels"].get(OWNER) == token,
                "Memory requires its owned internal network with private service-name resolution")

    def memory_ready(self, row, deadline, alive):
        probe(row, deadline, alive, None, fields=MEMORY_READY,
              request_headers={"Authorization": "Bearer " + self.module_key(MEMORY_TOKEN_KEY)})

    def prepare_unenrolled_mcp(self):
        path = self.state_root / MCP_ADAPTER / "connections.json"
        with path.open("x", encoding="ascii") as output:
            json.dump({"mode": "unenrolled", "connections": []}, output, sort_keys=True)
            output.write("\n")

    def prepare_unenrolled_n8n(self):
        # The Apple image supplies this empty catalog; the AMD intake does not.
        path = self.state_root / N8N_BRIDGE / "workflows.json"
        with path.open("xb") as output:
            output.write(b'{"workflows":[]}\n')
        (path.parent / "bridge-data").mkdir(mode=0o700)

    def prepare_enrolled_n8n(self, rows):
        require(self.full_resume and self.n8n_enrollment is not None, "n8n enrollment requires an existing Full installation")
        self.n8n_ports = {row["id"]: row["port"] for row in rows if row["id"] in {N8N_ENGINE, N8N_BRIDGE}}
        require(len(self.n8n_ports) == 2, "incomplete n8n topology")
        owned_state_dir(self.state_root / N8N_BRIDGE / "bridge-data")
        root = self.root / "n8n-local"
        root.mkdir(mode=0o700)
        for name, raw in self.n8n_enrollment.items():
            with os.fdopen(os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o400), "wb") as stream:
                stream.write(raw)
        self.n8n_network = f"rc19-{self.state['token']}-n8n"
        self.engine("network", "create", "--driver=bridge", "--internal", "--label", f"{OWNER}={self.state['token']}", self.n8n_network)
        network, = json.loads(self.engine("network", "inspect", self.n8n_network).stdout)
        require(network["name"] == self.n8n_network and network["driver"] == "bridge" and network["internal"] is True
                and network["dns_enabled"] is True and network["labels"].get(OWNER) == self.state["token"],
                "n8n enrollment requires its owned internal network")

    def project_n8n_registry(self):
        # Keep the retained installation registry unchanged; only the new Gateway sees the opted-in definition.
        source = self.state_root / "gateway/modules"
        target = self.root / "n8n-registry"
        target.mkdir(mode=0o700)
        for name in sorted(set(STOCK_GATEWAY_ROUTES) | {"coder"}):
            raw = self.n8n_definition if name == "n8n" else (owned_state_dir(source / name) / "module.yaml").read_bytes()
            folder = target / name
            folder.mkdir(mode=0o700)
            (folder / "module.yaml").write_bytes(raw)
        return target

    def n8n_ready(self, row, entry, deadline, alive):
        if row["id"] == N8N_ENGINE:
            script = ("Promise.all(['/healthz/readiness','/rest/settings'].map(path=>"
                      "fetch('http://127.0.0.1:'+process.argv[1]+path))).then(rows=>"
                      "process.exit(rows.every(r=>r.ok)?0:1),()=>process.exit(1))")
            while time.monotonic() < deadline:
                require(alive(), "owned n8n engine exited before readiness")
                if self.engine("exec", entry["container"], "node", "-e", script, str(row["port"]), allowed=(0, 1)).returncode == 0:
                    return
                time.sleep(0.25)
            raise ValueError("owned n8n engine readiness timed out")
        probe(row | {"probe": "/health"}, deadline, alive, None, status=204)
        # As in the Apple health check, prove the actual key can read the local engine.
        upstream = f"http://{N8N_ENGINE}:{self.n8n_ports[N8N_ENGINE]}/api/v1/workflows?limit=1"
        while time.monotonic() < deadline:
            require(alive(), "owned n8n bridge exited during authenticated readiness")
            result = self.engine("exec", entry["container"], "/bin/sh", "-ec",
                                 'wget -S -O /dev/null --header="X-N8N-API-KEY: $(cat /etc/bunker-n8n/api-key)" "$1"',
                                 "probe", upstream, allowed=(0, 1))
            if result.returncode == 0:
                return
            # A route that is not yet registered is transient; do not retry an invalid key.
            codes = re.findall(r"HTTP/\d(?:\.\d)?\s+(\d{3})\b", result.stderr)
            require(codes and codes[-1] in {"404", "503"}, "n8n authenticated readiness refused: HTTP " + (codes[-1] if codes else "unknown"))
            time.sleep(0.25)
        raise ValueError("n8n authenticated readiness timed out")

    def n8n_admin_ready(self, row, deadline, alive):
        # n8n readiness can precede REST registration during the first migrations.
        probe(row, deadline, alive, None)
        probe(row | {"probe": "/rest/settings"}, deadline, alive, None)

    def prepare_module_registry(self, ports):
        self.module_registry_ports = dict(ports)
        pinned = self.manifest["assets"][REGISTRY_ROLE]["sha256"]
        document = read_json(self.asset(REGISTRY_ROLE), limit=1 << 20, digest=pinned)
        definitions = render_module_registry(document, ports)
        if self.n8n_mode == "enrolled":
            self.n8n_definition = enrolled_n8n_definition(document, ports[N8N_BRIDGE])
        root = self.state_root / "gateway/modules"
        if self.full_resume:
            owned_state_dir(root)
            for name, raw in definitions.items():
                path = owned_state_dir(root / name) / "module.yaml"
                require(not path.is_symlink() and path.read_bytes() == raw, "Full module definition differs from signed plan")
            return
        root.mkdir(mode=0o700, parents=True)
        for name, raw in definitions.items():
            folder = root / name
            folder.mkdir(mode=0o700)
            (folder / "module.yaml").write_bytes(raw)

    def prepare_geo(self, row):
        require(row["expand_bytes"] >= GEO_EXPANDED_BYTES, "Geo generation exceeds its signed expansion budget")
        root = self.state_root / "module-geo/content"
        root.mkdir(mode=0o700)
        trust = self.asset("geo-public-trust").read_bytes()
        require(hashlib.sha256(trust).hexdigest() == GEO_TRUST_SHA, "Geo trust store does not match RC19")
        (root / "trust").mkdir(mode=0o700)
        (root / "trust/keys.json").write_bytes(trust)
        packs = []
        for role, (pack_id, version, expected_bytes) in GEO_PACKS.items():
            gazetteer = role == "geo-world-names"
            category = "gazetteer" if gazetteer else "packs"
            pack = unpack_geo_pack(self.asset(role), root / category, pack_id, version, expected_bytes, self.deadline)
            with (self.root / "logs" / f"{role}-verify.log").open("xb") as log:
                out = self.engine("run", "--rm", "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL",
                            "--security-opt=no-new-privileges", "--userns=keep-id:uid=10001,gid=10001", "--user=10001:10001",
                            "--entrypoint", "/usr/local/bin/geo-pack",
                            "--mount", f"type=bind,source={pack.parent.parent},target=/incoming,ro",
                            "--mount", f"type=bind,source={root / 'trust/keys.json'},target=/trust/keys.json,ro",
                            row["image"], "verify-gazetteer" if gazetteer else "verify",
                            "--source", f"/incoming/{pack_id}/{version}", "--trust-store", "/trust/keys.json", stderr_log=log)
            verified = json.loads(out.stdout, object_pairs_hook=unique)
            require(verified.get("id") == pack_id and verified.get("version") == version,
                    f"Geo verifier returned a different pack: {pack_id}")
            entry = {"id": pack_id, "version": version, "path": f"{category}/{pack_id}/{version}",
                     "sha256": self.manifest["assets"][role]["sha256"]}
            if role == ROADS:
                # The separately delivered address role pins the same signed pack member.
                with (pack / "search.sqlite").open("rb") as stream:
                    require(hashlib.file_digest(stream, "sha256").hexdigest()
                            == self.manifest["assets"]["geo-ru-addresses"]["sha256"],
                            "Geo pack and the signed address index differ")
                route = f"routing/{pack_id}/{version}"
                (root / route).mkdir(mode=0o700, parents=True)
                entry["routing"] = {"path": route}
            packs.append(entry)
        data = {"schema_version": "bunker.geo-staged-set/v1", "initial_basemap": "world-low",
                "release_manifest_sha256": self.state["identity"]["manifest_sha256"],
                "trust_sha256": GEO_TRUST_SHA, "verifier_image": row["image"], "packs": packs}
        with (root / "generation.json").open("x", encoding="ascii") as stream:
            json.dump(data, stream, sort_keys=True)
            stream.write("\n")

    def geo_ready(self, row, alive):
        record = self.state_root / "module-geo/content/generation.json"
        expected = hashlib.sha256(record.read_bytes()).hexdigest()
        deadline = min(self.deadline, time.monotonic() + 120)
        while time.monotonic() < deadline:
            require(namespace() == self.netns and alive(), "owned Geo exited before readiness")
            connection = http.client.HTTPConnection("127.0.0.1", row["port"], timeout=2)
            try:
                connection.request("GET", "/health")
                response = connection.getresponse()
                require(response.status == 204 and response.headers.get_all("X-Bunker-Geo-Health") == ["ok"]
                        and response.headers.get_all("X-Bunker-Geo-Content-SHA256") == [expected],
                        "Geo did not report the expected loaded generation")
                return expected
            except (OSError, http.client.HTTPException):
                time.sleep(0.25)
            finally:
                connection.close()
        raise ValueError("owned Geo readiness timed out")

    def load_service_image(self, name, source, image, *, store="oci"):
        scratch = self.root / (OPENCLAW_SCRATCH if store == OPENCLAW_STORE else "tmp")
        with (self.root / "logs" / f"{name}-load.log").open("xb") as log, \
                local_image_archive(source, name, image, scratch, self.deadline) as local:
            if local != source:
                log.write(b"Using a private OCI carrier with a local alias; manifest and blobs are unchanged.\n")
                log.flush()
            self.engine("load", "--input", str(local), log=log, store=store)

    def prepare_coder(self, row):
        target = self.root / "native" / CODER
        unpack(self.asset(CODER), target, CODER_PACKAGE, row["expand_bytes"], self.deadline)
        carrier = target / CODER_PACKAGE
        for component in ("module.yaml", "src/bunker_coder/api.py", "src/bunker_coder/worker.py"):
            path = carrier / component
            require(path.is_file() and path.resolve() == path, f"invalid signed Coder file: {component}")
        wheels = sorted((carrier / "offline-wheels").glob("*.whl"))
        require(wheels and all(path.is_file() and path.resolve() == path for path in wheels), "missing or unsafe Coder wheels")
        python = target / "venv/bin/python"
        with (self.root / "logs" / "coder-install.log").open("xb") as log:
            venv_env = self.env | {"PIP_CONFIG_FILE": "/dev/null", "PIP_DISABLE_PIP_VERSION_CHECK": "1"}
            for command in ([PYTHON, "-Im", "venv", str(python.parent.parent)],
                            [str(python), "-Im", "pip", "install", "--no-index", "--no-deps", *map(str, wheels)],
                            [str(python), "-Im", "pip", "check"]):
                result = subprocess.run(command, cwd=target, env=venv_env, stdin=subprocess.DEVNULL,
                                        stdout=log, stderr=log, check=False,
                                        timeout=max(1, self.deadline - time.monotonic()))
                require(result.returncode == 0, f"offline Coder setup failed (exit {result.returncode})")
            require(self.engine("info", "--format", "{{.Host.Security.Rootless}}", store="coder-oci").stdout.strip()
                    == "true", "Coder sandbox must use rootless Podman")
            if not self.full_resume:
                self.engine("load", "--input", str(self.asset("coder-job")), log=log, store="coder-oci")
        ref = CODER_JOB_PREFIX + row["coder_job_manifest"]
        details = self.engine("image", "inspect", "--format", "{{.Digest}} {{.Id}} {{.Os}} {{.Architecture}}",
                              ref, store="coder-oci").stdout.split()
        require(len(details) == 4 and details[0] == row["coder_job_manifest"]
                and details[1].removeprefix("sha256:") == row["coder_job_config"][7:]
                and details[2:] == ["linux", "amd64"], "Coder job differs from its signed OCI identity")
        wrappers = target / "bin"
        wrappers.mkdir(mode=0o700)
        wrapper = wrappers / "podman"
        # The pinned runner only needs 'run'; keep loading and inspection in the driver.
        with wrapper.open("x", encoding="ascii") as stream:
            stream.write('#!/bin/sh\n[ "$1" = run ] || exit 64\nshift\nexec '
                         + shlex.join(self.engine_prefix("coder-oci")) + ' run --pull=never --http-proxy=false '
                         + shlex.quote("--label=" + OWNER + "=" + self.state["token"]) + ' "$@"\n')
        wrapper.chmod(0o700)

    def start_coder(self, row, entry, ports, log):
        target = self.root / "native" / CODER
        state = self.state_root / CODER
        workspace = state / "workspace"
        registry = self.state_root / "gateway" / "modules" / "coder"
        if self.full_resume:
            owned_state_dir(workspace)
            path = owned_state_dir(registry) / "module.yaml"
            require(not path.is_symlink() and path.read_bytes() == (target / CODER_PACKAGE / "module.yaml").read_bytes(),
                    "retained Coder definition differs from signed carrier")
        else:
            workspace.mkdir(mode=0o700)
            registry.mkdir(mode=0o700, parents=True)
            shutil.copyfile(target / CODER_PACKAGE / "module.yaml", registry / "module.yaml")
        profile = {"image": CODER_JOB_PREFIX + row["coder_job_manifest"],
                   "argv": ["python3", "-I", "-B", "main.py"], "timeout_seconds": 30,
                   "cpu": 1, "memory_mb": 512, "pids": 64, "tmp_mb": 64, "output_limit_bytes": 262144}
        key = hmac.digest(self.module_secret.encode("ascii"), b"bunker.module.jobs/v1:coder", "sha256")
        env = self.env | {
            "PATH": str(target / "bin") + ":" + self.env["PATH"],
            "PYTHONPATH": str(target / CODER_PACKAGE / "src"),
            "BUNKER_MODULE_SIGNING_KEY": base64.urlsafe_b64encode(key).decode("ascii").rstrip("="),
            "CODER_STORAGE_DIR": str(state), "CODER_DATABASE_URL": "sqlite:///" + str(state / "coder.db"),
            "CODER_WORKSPACE_ROOTS_JSON": json.dumps({"rc19-test": str(workspace)}),
            "CODER_WORKSPACE_ACL_JSON": json.dumps({"rc19-test": [self.expand(row["workspace_user"], row, ports)]}),
            "CODER_LISTEN_HOST": "127.0.0.1", "CODER_LISTEN_PORT": str(row["port"]),
            "CODER_SANDBOX_BACKEND": "oci", "CODER_SANDBOX_RUNTIME": "podman",
            "CODER_RUNTIME_PROFILES_JSON": json.dumps({"python-run": profile}),
            "CODER_PLANNER_MODE": "local-llm", "CODER_LLM_URL": f"http://127.0.0.1:{ports['vulkan']}",
            "CODER_LLM_MODEL": self.state["identity"]["model"],
        }
        python = str(target / "venv/bin/python")
        # Journal the worker before the API so reverse teardown quiesces ingress first.
        worker = {"id": CODER + "-worker", "kind": "native"}
        self.state["entries"][-1:] = [worker, entry]
        write_journal(self.root, self.state)
        with (self.root / "logs" / "module-coder-worker.log").open("xb") as worker_log:
            worker_env = self.coder_podman_env() | env
            worker_alive = self.spawn(worker, [python, "-Bsm", "bunker_coder.worker"], target, worker_env, worker_log)
        api_alive = self.spawn(entry, [python, "-Bsm", "bunker_coder.api"], target, env, log)
        return lambda: worker_alive() and api_alive()

    def module_key(self, name):
        key = hmac.digest(self.module_secret.encode("ascii"), f"bunker.module.jobs/v1:{name}".encode("ascii"), "sha256")
        return base64.urlsafe_b64encode(key).decode("ascii").rstrip("=")

    def start_store_bridge(self, row, entry, log, ports):
        require(row["id"] in {ARCHIVARIUS, DATACLERK}, "unknown owned store/bridge pair")
        module = row["id"].removeprefix("module-")
        store_id = row["id"] + "-store"
        store = {**row["store"], "id": store_id, "port": row["store_port"],
                 **{key: row[key] for key in ("image", "uid", "gid")}}
        if self.full_resume:
            owned_state_dir(self.state_root / store_id)
        else:
            (self.state_root / store_id).mkdir(mode=0o700, exist_ok=True)
        store_entry = {"id": store_id, "kind": "oci", "container": "rc19-" + self.state["token"] + "-" + store_id}
        self.state["entries"][-1:] = [store_entry, entry]
        write_journal(self.root, self.state)
        private = {"BUNKER_MODULE_SIGNING_KEY": self.module_key(module)}
        store_env = {key: self.expand(value, store, ports) for key, value in store["env"].items()}
        with (self.root / "logs" / (store_id + ".log")).open("xb") as store_log:
            store_alive = self.container(store, store_entry, [], store_env, store_log,
                                         secrets_env=private | {f"{module.upper()}_ADMIN_TOKEN":
                                                                getattr(self, module + "_admin", None) or secrets.token_hex(32)})
        probe(store, min(self.deadline, time.monotonic() + 60), store_alive, None, status=store["status"])
        bridge_env = {key: self.expand(value, row, ports) for key, value in row["env"].items()}
        bridge_alive = self.container(row, entry, row["argv"], bridge_env, log, secrets_env=private)
        return lambda: store_alive() and bridge_alive()

    def archivarius_ready(self, row, alive, timeout):
        deadline = min(self.deadline, time.monotonic() + timeout)
        while time.monotonic() < deadline:
            require(namespace() == self.netns and alive(), "owned Archivarius pair exited before readiness")
            conn = http.client.HTTPConnection("127.0.0.1", row["port"], timeout=2)
            try:
                conn.request("GET", row["probe"])
                response = conn.getresponse()
                require(response.status == 204 and response.headers.get_all("X-Archivarius-Health") == ["ok"],
                        f"Archivarius bridge did not prove healthy storage (HTTP {response.status})")
                return
            except (OSError, http.client.HTTPException):
                time.sleep(0.25)
            finally:
                conn.close()
        raise ValueError("owned Archivarius readiness timed out")

    def native(self, row, entry, args, env, log):
        name = row["id"]
        _, prefix, filename = NATIVE[name]
        root = self.root / "native" / name
        cwd = root / prefix if prefix else root.parent
        executable = root / prefix / filename if prefix else root
        argv = [NODE, str(executable)] if name == "console" else [str(executable)]
        if name == "vulkan":
            env["LD_LIBRARY_PATH"] = str(cwd)
        if name == "gateway":
            env["QDRANT_API_KEY"] = self.qdrant_key
            if self.state["identity"]["scope"] == "full":
                owned_state_dir(self.chat_socket.parent)
                info = self.chat_socket.lstat()
                require(stat.S_ISSOCK(info.st_mode) and info.st_uid == os.geteuid()
                        and self.chat_socket.resolve() == self.chat_socket
                        and env.get("BUNKER_LOCAL_LLM_SOCKET") == str(self.chat_socket)
                        and env.get("BUNKER_BOOTSTRAP_USER_ID") == self.installed_owner,
                        "Full Gateway requires the owned native Vulkan socket and Coder bootstrap owner")
                # Check that the actual Unix listener serves this run's selected model, not just a socket file.
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
                    conn.settimeout(min(5, max(1, self.deadline - time.monotonic())))
                    conn.connect(str(self.chat_socket))
                    conn.sendall(b"GET /v1/models HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                    with http.client.HTTPResponse(conn) as reply:
                        reply.begin()
                        raw = reply.read(65537)
                        require(reply.status == 200 and len(raw) <= 65536
                                and [item["id"] for item in json.loads(raw)["data"]] == [self.state["identity"]["model"]],
                                "native Vulkan socket does not serve the selected model")
                env["BUNKER_MODULE_TOKEN_SECRET"] = self.module_secret
                env["BUNKER_PROTOCOLIST_URL"] = f"http://127.0.0.1:{self.module_registry_ports[PROTOCOLIST_API]}"
                env["BUNKER_MEMORY_URL"] = f"http://127.0.0.1:{self.module_registry_ports[MEMORY]}"
                env["BUNKER_MEMORY_TOKEN"] = self.module_key(MEMORY_TOKEN_KEY)
                env["BUNKER_OPENCLAW_URL"] = f"http://127.0.0.1:{self.module_registry_ports[OPENCLAW]}"
                if self.n8n_mode == "enrolled":
                    env["BUNKER_MODULES_DIR"] = str(self.project_n8n_registry())
                    env["BUNKER_INSTALLED_N8N_TOOLS_ENABLED"] = "true"
                return self.start_full_gateway(entry, [*argv, *args], cwd, env, log)
        return self.spawn(entry, [*argv, *args], cwd, env, log)

    def protocolist_grant_path(self):
        return (self.root / "private-grants" / "protocolist-model-grant" if self.full_resume
                else self.state_root / PROTOCOLIST_WORKER / PROTOCOLIST_GRANT_FILE)

    def start_full_gateway(self, entry, argv, cwd, env, log):
        generation = self.state["token"]
        token = (generation + "_" + secrets.token_hex(32)).encode("ascii")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(self.protocolist_grant_path(), flags, 0o400), "wb") as stream:
            stream.write(token)
        self.protocolist_grant_sha = hashlib.sha256(token).hexdigest()

        # Core uses the same generation frame and live writer as the Apple launcher.
        reader, writer = os.pipe()
        try:
            os.set_blocking(reader, False)
            os.write(writer, bytes.fromhex(generation))
            fence = {"id": PROTOCOLIST_FENCE, "kind": "native"}
            self.state["entries"].insert(self.state["entries"].index(entry), fence)
            write_journal(self.root, self.state)
            holder = self.spawn(fence, [PYTHON, "-IBc", "import signal; signal.pause()"],
                                self.root, self.env, log, pass_fds=(writer,))
            env = env | {"BUNKER_LLM_CLIENTS": f"{PROTOCOLIST_WORKER}={token.decode('ascii')},"
                                             f"{OPENCLAW_CLIENT}={self.read_openclaw_grant()}",
                         "BUNKER_FULL_WORKER_FENCE": f"{generation}:{reader}"}
            gateway = self.spawn(entry, argv, cwd, env, log, pass_fds=(reader,))
            return lambda: holder() and gateway()
        finally:
            os.close(reader)
            os.close(writer)

    def spawn(self, entry, argv, cwd, env, log, *, pass_fds=()):
        name = entry["id"]
        env = env | {OWNER_ENV: self.state["token"] + "-" + name}
        p = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                             stdout=log, stderr=log, start_new_session=True, pass_fds=pass_fds)
        fields = proc_fields(p.pid)
        require(fields is not None and fields[1] == p.pid, f"{name} native process did not enter its own group")
        entry.update(pid=p.pid, ticks=fields[2])
        write_journal(self.root, self.state)
        return lambda: p.poll() is None

    def container(self, row, entry, args, env, log, *, secrets_env=None):
        token = self.state["token"]
        memory = row["id"] in MEMORY_SERVICES
        store = entry.get("store", "oci")
        require(store == (OPENCLAW_STORE if row["id"] == OPENCLAW else "oci"), "invalid runtime OCI store")
        network = self.memory_network if memory else "none" if row["id"] == OPENCLAW else "host"
        enrolled = self.n8n_mode == "enrolled" and row["id"] in {N8N_ENGINE, N8N_BRIDGE}
        if enrolled:
            network = self.n8n_network
            env = dict(env)
            if row["id"] == N8N_ENGINE:
                env["N8N_LISTEN_ADDRESS"] = "0.0.0.0"
            else:
                env.update(LISTEN_ADDR=f"0.0.0.0:{row['port']}", N8N_BASE_URL=f"http://{N8N_ENGINE}:{self.n8n_ports[N8N_ENGINE]}",
                           N8N_WORKFLOW_MODE="enrolled", N8N_API_KEY_FILE=N8N_FILES["api-key"],
                           N8N_WEBHOOK_AUTH_TOKEN_FILE=N8N_FILES["webhook-authorization"], N8N_WORKFLOWS_FILE=N8N_CATALOG_TARGET)
        elif self.n8n_mode == "admin" and row["id"] == N8N_ENGINE:
            url = f"http://localhost:{row['port']}/"
            env = env | {"N8N_EDITOR_BASE_URL": url, "WEBHOOK_URL": url}
        command = ["run", "--detach", "--name", entry["container"], "--label", f"{OWNER}={token}",
                   "--pull=never", "--network=" + network,
                   "--cap-drop=ALL", "--security-opt=no-new-privileges",
                   f"--userns=keep-id:uid={row['uid']},gid={row['gid']}", f"--user={row['uid']}:{row['gid']}",
                   "--http-proxy=false", "--log-driver=k8s-file"]
        if row["id"] in {ARCHIVARIUS, ARCHIVARIUS_STORE, DATACLERK, DATACLERK_STORE, "wiki-indexer",
                         *UNENROLLED_HEADERS, MEMORY, MEMORY_RUNTIME, MEMORY_WORKER}:
            command.extend(("--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=32m,mode=1777"))
        elif row["id"] in {PROTOCOLIST_API, PROTOCOLIST_WORKER, MEDIA_LIBRARY}:
            command.extend(("--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=256m,mode=1777"))
        elif row["id"] == OPENCLAW:
            owner_root = self.state_root / OPENCLAW
            owner_info = owner_root.lstat()
            cache = owner_root / "openclaw-cache"
            require(owner_root.resolve(strict=True) == owner_root and stat.S_ISDIR(owner_info.st_mode)
                    and owner_info.st_uid == os.geteuid() and stat.S_IMODE(owner_info.st_mode) == 0o700,
                    "expected a private OpenClaw cache directory")
            if self.full_resume:
                owned_state_dir(cache)
            else:
                require(not os.path.lexists(cache), "expected a new private OpenClaw cache directory")
                cache.mkdir(mode=0o700)
            command.extend(("--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                            "--mount", f"type=bind,source={cache},target={OPENCLAW_CACHE},rw"))
        elif row["id"] == MEMORY_DB:
            socket_root = self.root / "tmp" / "postgres-socket" if self.full_resume else self.state_root / MEMORY_DB / "socket"
            require(socket_root.parent.resolve(strict=True) == socket_root.parent and not os.path.lexists(socket_root),
                    "expected a new private PostgreSQL socket directory")
            socket_root.mkdir(mode=0o700)
            # keep-id maps the owner of the private bind mount to PostgreSQL's UID/GID 999.
            command.extend(("--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m,mode=1777",
                            "--mount", f"type=bind,source={socket_root},target={MEMORY_DB_SOCKET},rw"))
        if row["entrypoint"] is not None:
            command.extend(("--entrypoint", row["entrypoint"]))
        for key, value in env.items():
            command.extend(("--env", f"{key}={value}"))
        injected = dict(secrets_env or {})
        if row["id"] == MEMORY:
            command.extend(("--publish", f"127.0.0.1:{row['port']}:{MEMORY_PROVIDER_PORT}"))
            injected["BUNKER_MEMORY_TOKEN"] = self.module_key(MEMORY_TOKEN_KEY)
        elif row["id"] == MEMORY_DB:
            command.extend(("--network-alias", MEMORY_DB_ALIAS))
            injected["POSTGRES_PASSWORD"] = self.memory_db_password
        elif row["id"] in {MEMORY_RUNTIME, MEMORY_WORKER}:
            if row["id"] == MEMORY_RUNTIME:
                command.extend(("--network-alias", MEMORY_RUNTIME_ALIAS))
            injected["MEMORY_RUNTIME_POSTGRES_DSN"] = (
                f"postgresql+psycopg://memory:{self.memory_db_password}@{MEMORY_DB_ALIAS}:5432/memory_runtime")
        for key in injected:
            command.extend(("--env", key))
        credential_name = {"qdrant": "QDRANT__SERVICE__API_KEY", WIKI_WORKER: "QDRANT_API_KEY",
                           MEDIA_LIBRARY: "QDRANT_API_KEY"}.get(row["id"])
        if credential_name:
            command.extend(("--env", credential_name))
            injected[credential_name] = self.qdrant_key
        if row["id"] == "module-geo":
            content = self.state_root / "module-geo/content"
            valhalla = self.state_root / "valhalla/graph"
            road_id, road_version, _ = GEO_PACKS[ROADS]
            command.extend(("--env", "BUNKER_MODULE_SIGNING_KEY", "--add-host", "geo-valhalla:127.0.0.1",
                            "--mount", f"type=bind,source={content},target={GEO_CONTENT},ro",
                            "--mount", f"type=bind,source={valhalla},target={GEO_CONTENT}/routing/{road_id}/{road_version},ro"))
            injected["BUNKER_MODULE_SIGNING_KEY"] = self.module_key("geo")
        if row["id"] in UNENROLLED_HEADERS:
            command.extend(("--env", "BUNKER_MODULE_SIGNING_KEY"))
            injected["BUNKER_MODULE_SIGNING_KEY"] = self.module_key(row["id"].removeprefix("module-"))
        if row["id"] in {PROTOCOLIST_API, PROTOCOLIST_WORKER}:
            command.extend(("--env", "BUNKER_MODULE_SIGNING_KEY"))
            injected["BUNKER_MODULE_SIGNING_KEY"] = self.module_key("protocolist")
        if row["id"] == MEDIA_LIBRARY:
            command.extend(("--env", "BUNKER_MODULE_SIGNING_KEY"))
            injected["BUNKER_MODULE_SIGNING_KEY"] = self.module_key("media-library")
        if row["id"] == PROTOCOLIST_WORKER:
            command.extend(("--mount", f"type=bind,source={self.protocolist_grant_path()},target={PROTOCOLIST_GRANT},ro",
                            "--env", f"PROTOCOLIST_LLM_WORKER_GRANT_SHA256={self.protocolist_grant_sha}"))
        if row["id"] == MCP_ADAPTER:
            source = self.state_root / MCP_ADAPTER / "connections.json"
            command.extend(("--mount", f"type=bind,source={source},target={MCP_CONFIG_TARGET},ro"))
        if row["id"] == N8N_BRIDGE:
            if enrolled:
                command.extend(("--publish", f"127.0.0.1:{row['port']}:{row['port']}",
                                "--mount", f"type=bind,source={self.state_root / N8N_BRIDGE / 'bridge-data'},target=/var/lib/bunker-n8n,rw"))
                for name, target in N8N_FILES.items():
                    command.extend(("--mount", f"type=bind,source={self.root / 'n8n-local' / name},target={target},ro"))
            else:
                source = self.state_root / N8N_BRIDGE / "workflows.json"
                command.extend(("--mount", f"type=bind,source={source},target={N8N_CATALOG_TARGET},ro"))
        elif enrolled and row["id"] == N8N_ENGINE:
            command.extend(("--network-alias", N8N_ENGINE))
        if row["id"] == "valhalla":
            graph = self.state_root / "valhalla" / "graph"
            command.extend(("--mount", f"type=bind,source={graph},target=/custom_files,ro"))
        for mount in row["mounts"]:
            kind, key = mount["source"].split(":", 1)
            if kind == "state":
                owner = PROTOCOLIST_API if row["id"] == PROTOCOLIST_WORKER else row["id"]
                source = self.state_root / owner / key
                if self.resuming:
                    owned_state_dir(source)
                else:
                    source.mkdir(mode=0o700, exist_ok=True)
                mode = "rw"
                if row["id"] in {MEDIA_LIBRARY, OPENCLAW}:
                    require(source.resolve(strict=True) == source and source.is_dir()
                            and source.stat().st_uid == os.geteuid() and stat.S_IMODE(source.stat().st_mode) == 0o700,
                            f"{row['id']} state is not private and owned")
                    if mount["target"] == "/media":
                        mode = "ro"
            else:
                source, mode = self.asset(key), "ro"
            command.extend(("--mount", f"type=bind,source={source},target={mount['target']},{mode}"))
        self.engine(*command, row["image"], *args, log=log, process_env=injected, store=store)
        return lambda: (self.container_status(entry) or ("", None))[0] == "running"

    def container_status(self, entry):
        name = entry["container"]
        store = entry.get("store", "oci")
        if self.engine("container", "exists", name, allowed=(0, 1), store=store).returncode == 1:
            return None
        details = self.engine("container", "inspect", "--format",
                              '{{ index .Config.Labels "' + OWNER + '" }} {{.State.Status}} {{.State.ExitCode}}', name, store=store)
        fields = details.stdout.split()
        require(len(fields) == 3 and fields[0] == self.state["token"] and fields[2].lstrip("-").isdigit(), "OCI owner mismatch")
        return fields[1], int(fields[2])

    def special_probe(self, row, entry):
        state = self.container_status(entry)
        require(state is not None, f"{row['id']} container vanished")
        status, code = state
        if row["probe"] == "exit-zero":
            if status in {"exited", "stopped"}:
                require(code == 0, f"{row['id']} exited with code {code}")
                return True
            return False
        require(status == "running", f"{row['id']} exited before readiness")
        if row["probe"] == "protocolist-heartbeat":
            return self.engine("exec", entry["container"], "/app/.venv/bin/python", "-m",
                               "bunker_protocolist.worker_health", allowed=(0, 1)).returncode == 0
        return self.engine("exec", entry["container"], *MEMORY_PRIVATE_PROBES[row["probe"]],
                           allowed=(0, 1, 2)).returncode == 0

    def qdrant_query(self, row, method, path, *, status=200, data=None, authenticated=True, timeout=5):
        require(namespace() == self.netns and time.monotonic() < self.deadline, "Qdrant scope or deadline changed")
        connection = http.client.HTTPConnection("127.0.0.1", row["port"],
                                                timeout=min(timeout, self.deadline - time.monotonic()))
        headers = {"Content-Type": "application/json"}
        if authenticated:
            headers["api-key"] = self.qdrant_key
        try:
            body = None if data is None else json.dumps(data, ensure_ascii=False, allow_nan=False,
                                                        separators=(",", ":")).encode("utf-8")
            connection.request(method, path, body=body, headers=headers)
            reply = connection.getresponse()
            require(reply.status == status, f"Qdrant refused {method} {path}: HTTP {reply.status}")
            if status != 200:
                return None
            body = json.loads(reply.read(1 << 20))
            require(body["status"] == "ok", f"Qdrant did not acknowledge {method} {path}")
            return body["result"]
        finally:
            connection.close()

    def restore_english_wiki(self, row, alive, *, restore=True):
        end = min(self.deadline, time.monotonic() + 60)
        while True:
            require(alive() and time.monotonic() < end, "owned Qdrant startup did not complete")
            try:
                collections = self.qdrant_query(row, "GET", "/collections")
                break
            except (OSError, http.client.HTTPException):
                time.sleep(0.25)
        self.qdrant_query(row, "GET", "/collections", status=401, authenticated=False)
        base = "/collections/" + WIKI_EN_COLLECTION
        if restore:
            require(collections == {"collections": []}, "refusing to restore into nonempty Qdrant storage")
            restored = self.qdrant_query(row, "PUT", base + "/snapshots/recover?wait=true",
                                         data={"location": "file:///mnt/index.snapshot", "priority": "snapshot",
                                               "checksum": WIKI_EN_SNAPSHOT_SHA}, timeout=300)
            require(restored is True, "Qdrant did not acknowledge the signed English snapshot")
        else:
            names = {item["name"] for item in collections["collections"]}
            require(WIKI_EN_COLLECTION in names if self.full_resume else names == {WIKI_EN_COLLECTION},
                    "resumed installation does not have the original English Wiki collection")
        end = min(self.deadline, time.monotonic() + 180)
        while True:
            require(alive() and time.monotonic() < end, "restored Qdrant collection did not become ready")
            info = self.qdrant_query(row, "GET", base)
            if info["status"] == "green" and info["optimizer_status"] == "ok":
                break
            time.sleep(0.5)
        vector = info["config"]["params"]["vectors"]
        require(vector["size"] == 384 and vector["datatype"] == "float16" and vector["distance"] == "Cosine",
                "English snapshot vector profile differs from RC19")
        tags = {"lang": "en", "archive_sha256": WIKI_EN_ZIM_SHA, "index_generation": WIKI_EN_GENERATION}
        filters = {"must": [{"key": key, "match": {"value": value}} for key, value in tags.items()]}
        count_url = base + "/points/count"
        count = self.qdrant_query(row, "POST", count_url, data={"exact": True}, timeout=60)["count"]
        checked = self.qdrant_query(row, "POST", count_url, data={"exact": True, "filter": filters}, timeout=60)["count"]
        require(count == checked == WIKI_EN_POINTS, "English snapshot points do not match exact RC19 provenance")
        self.qdrant_query(row, "GET", base, status=401, authenticated=False)
        return {"collection": WIKI_EN_COLLECTION, "exact_points": count, "archive_points": checked,
                "archive_sha256": WIKI_EN_ZIM_SHA, "snapshot_sha256": WIKI_EN_SNAPSHOT_SHA}

    def load_apple_wiki_transport(self):
        source = self.asset(WIKI_TRANSPORT)
        require(hashlib.sha256(source.read_bytes()).hexdigest() == WIKI_TRANSPORT_SHA,
                "reviewed Apple Wiki transport changed")
        return runpy.run_path(str(source))

    def supervisor_args(self, action):
        identity = self.state["identity"]
        argv = [sys.executable, "-IB", str(Path(__file__).resolve()), action,
                "--prepared", str(self.prepared), "--runtime", str(self.root)]
        for key in ("run_id", "scope", "model", "manifest_sha256"):
            argv.extend(("--" + key.replace("_", "-"), identity[key]))
        return argv

    def start_wiki_worker(self, entry, log):
        return self.spawn(entry, self.supervisor_args("wiki-supervise"), self.root,
                          self.env | {"QDRANT_API_KEY": self.qdrant_key}, log)

    def openclaw_grant_path(self):
        return (self.root / "private-grants" / "openclaw-model-grant" if self.full_resume
                else self.state_root / OPENCLAW / "model-grant")

    def prepare_openclaw_store(self):
        require(self.state["identity"]["scope"] == "full", "OpenClaw storage is Full-only")
        (self.root / OPENCLAW_SCRATCH).mkdir(mode=0o700)

    def read_openclaw_grant(self):
        with os.fdopen(os.open(self.openclaw_grant_path(), os.O_RDONLY | os.O_NOFOLLOW), "rb") as stream:
            state = os.fstat(stream.fileno())
            require(stat.S_ISREG(state.st_mode) and stat.S_IMODE(state.st_mode) == 0o400
                    and state.st_uid == os.geteuid(), "OpenClaw model grant is not private and owned")
            token = stream.read(65)
        require(re.fullmatch(rb"[0-9a-f]{64}", token), "OpenClaw model grant has the wrong format")
        return token.decode("ascii")

    def load_apple_openclaw_transport(self):
        source = self.asset(OPENCLAW_TRANSPORT)
        with source.open("rb") as stream:
            raw = stream.read(16_385)
        require(len(raw) <= 16_384 and hashlib.sha256(raw).hexdigest() == OPENCLAW_TRANSPORT_SHA,
                "reviewed Apple OpenClaw transport changed")
        stock = {}
        exec(compile(raw, str(source), "exec"), stock)
        require(stock["PORT"] == OPENCLAW_MODEL_PORT, "unexpected Apple OpenClaw transport port")
        return stock

    def selected_openclaw_model(self):
        identity = self.state["identity"]
        model = identity["model"]
        require(identity["scope"] == "full" and isinstance(model, str)
                and model in self.manifest["models"], "OpenClaw requires the signed selected Full model")
        return model

    def start_openclaw(self, row, entry, args, env, log):
        selected = self.selected_openclaw_model()
        stock = self.load_apple_openclaw_transport()
        token = secrets.token_hex(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        with os.fdopen(os.open(self.openclaw_grant_path(), flags, 0o400), "w", encoding="ascii") as stream:
            stream.write(token)
        model = stock["model_environment"](selected, token, PROTOCOLIST_CONTEXT)
        require(env.keys().isdisjoint(model) and "OPENCLAW_GATEWAY_TOKEN" not in env, "foreign OpenClaw credentials")
        model.pop("BUNKER_CORE_LLM_TOKEN")
        private = {"BUNKER_CORE_LLM_TOKEN": token,
                   "OPENCLAW_GATEWAY_TOKEN": getattr(self, "openclaw_gateway_token", None) or secrets.token_hex(32)}
        carrier = self.container(row, entry, args, env | model, log, secrets_env=private)
        relay = {"id": OPENCLAW_RELAY, "kind": "native"}
        self.state["entries"].append(relay)
        write_journal(self.root, self.state)
        with (self.root / "logs" / f"{OPENCLAW_RELAY}.log").open("xb") as relay_log:
            ready = self.spawn(relay, self.supervisor_args("openclaw-supervise"), self.root, self.env, relay_log)
        return lambda: ready() and carrier()

    def supervise_openclaw(self, rows):
        saved = read_json(self.root / JOURNAL)
        require(saved["identity"] == self.state["identity"] and saved["namespace"] == self.netns
                and saved["identity"]["scope"] == "full",
                "foreign OpenClaw supervisor invocation")
        selected = self.selected_openclaw_model()
        self.state = saved
        require(owned_proc(os.getpid(), self.state["token"] + "-" + OPENCLAW_RELAY), "unowned OpenClaw supervisor")
        row, = (value for value in rows if value["id"] == OPENCLAW)
        owner, = (value for value in self.state["entries"] if value["id"] == OPENCLAW)
        require(owner.get("store") == OPENCLAW_STORE, "OpenClaw journal has the wrong OCI store")
        gateway_port, = (value["port"] for value in rows if value["id"] == "gateway")
        token = self.read_openclaw_grant()
        stock = self.load_apple_openclaw_transport()

        def confirm():
            require(namespace() == self.netns and (self.container_status(owner) or (None,))[0] == "running",
                    "owned OpenClaw service is unavailable")

        def confirm_gateway(client, server):
            require(server == ("127.0.0.1", gateway_port), "foreign OpenClaw model endpoint")
            state = read_json(self.root / JOURNAL)
            require(all(state[key] == saved[key] for key in ("identity", "namespace", "token")),
                    "OpenClaw model generation changed")
            gateway, = (value for value in state["entries"] if value["id"] == "gateway")
            require(type(gateway.get("pid")) is int and type(gateway.get("ticks")) is int
                    and not gateway.get("stopped"), "owned Gateway is not running")
            openclaw_gateway_peer(gateway["pid"], gateway["ticks"], saved["token"] + "-gateway", client, server)

        def healthy():
            try:
                confirm()
                relay.require_running()
                result = self.engine("exec", owner["container"], "node", "-e",
                                     f"fetch('http://127.0.0.1:{OPENCLAW_PORT}{OPENCLAW_PROBE}',"
                                     "{redirect:'error',signal:AbortSignal.timeout(1000)})"
                                     ".then(r=>process.exit(r.status===200?0:1),()=>process.exit(1))",
                                     allowed=(0, 1), timeout=1.5, store=OPENCLAW_STORE)
                return result.returncode == 0
            except (OSError, ValueError):
                return False

        confirm()
        stopped = Event()
        signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        command = [*self.engine_prefix(OPENCLAW_STORE), "exec", "--interactive", owner["container"], "node", "-e", stock["GUEST"]]
        child = subprocess.Popen(command, cwd=self.root, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 env=self.engine_env(OPENCLAW_STORE) | {OWNER_ENV: os.environ[OWNER_ENV]})
        relay = stock["Relay"](child, gateway_port, selected, token, confirm, confirm_gateway)
        try:
            require(relay.ready.wait(timeout=10), "Apple OpenClaw model guest did not answer")
            with OpenClawStatusServer(("127.0.0.1", row["port"]), OpenClawStatusHandler) as status:
                status.ready = healthy
                while not stopped.is_set():
                    relay.require_running()
                    status.handle_request()
        finally:
            relay.close(timeout=3)

    def start_media_library(self, row, entry, args, env, log):
        relay = {"id": MEDIA_RELAY, "kind": "native"}
        self.state["entries"].insert(self.state["entries"].index(entry), relay)
        write_journal(self.root, self.state)
        with (self.root / "logs" / f"{MEDIA_RELAY}.log").open("xb") as relay_log:
            relay_alive = self.spawn(relay, self.supervisor_args("mediaman-supervise"), self.root, self.env, relay_log)
        ready = self.root / MEDIA_RELAY_STATE
        deadline = min(self.deadline, time.monotonic() + 15)
        while time.monotonic() < deadline:
            require(relay_alive(), "owned Media Library relay exited before readiness")
            if ready.is_file():
                require(read_json(ready, limit=4096) == {"identity": self.state["identity"], "port": MEDIA_RELAY_PORT},
                        "Media Library relay readiness has the wrong owner or port")
                carrier_alive = self.container(row, entry, args, env, log)
                return lambda: relay_alive() and carrier_alive()
            time.sleep(.2)
        raise ValueError("owned Media Library embedding relay did not become ready")

    def supervise_mediaman(self, rows):
        saved = read_json(self.root / JOURNAL)
        require(saved["identity"] == self.state["identity"] and saved["namespace"] == self.netns
                and self.state["identity"]["scope"] == "full", "foreign Media Library supervisor invocation")
        self.state = saved
        require(owned_proc(os.getpid(), self.state["token"] + "-" + MEDIA_RELAY), "unowned Media Library supervisor")
        embedding, = (row for row in rows if row["id"] == "embeddings")
        owner, = (row for row in self.state["entries"] if row["id"] == "embeddings")

        def confirm():
            require(namespace() == self.netns and (self.container_status(owner) or (None,))[0] == "running",
                    "owned Media Library All-MiniLM service is unavailable")

        source = self.asset(MEDIA_TRANSPORT)
        with source.open("rb") as stream:
            raw = stream.read(16_385)
        require(len(raw) <= 16_384 and hashlib.sha256(raw).hexdigest() == MEDIA_TRANSPORT_SHA,
                "reviewed Apple Media Library transport changed")
        stock = {}
        exec(compile(raw, str(source), "exec"), stock)
        require(stock["PORT"] == MEDIA_RELAY_PORT and stock["MODEL"] == "all-minilm",
                "unexpected Apple Media Library transport contract")
        confirm()
        stopped = Event()
        signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        child = subprocess.Popen([sys.executable, "-IBc", stock["GUEST"]], cwd=self.root,
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        relay = stock["Relay"](child, embedding["port"], confirm)
        try:
            require(relay.ready.wait(timeout=10), "Apple Media Library guest did not answer")
            relay.require_running()
            write_journal(self.root, {"identity": self.state["identity"], "port": MEDIA_RELAY_PORT}, MEDIA_RELAY_STATE)
            while not stopped.wait(.25):
                relay.require_running()
        finally:
            relay.close(timeout=3)

    def wiki_worker_scheduled(self, alive, timeout):
        deadline = min(self.deadline, time.monotonic() + timeout)
        path = self.root / WIKI_WORKER_STATE
        while time.monotonic() < deadline:
            if path.is_file():
                status = read_json(path, limit=1 << 20)
                require(status.get("identity") == self.state["identity"] and status.get("status") != "failed",
                        "Full background Wiki worker failed or has the wrong owner")
                if status.get("status") in {"indexing", "complete"}:
                    require(status["status"] == "complete" or alive(), "owned Wiki supervisor stopped")
                    return
            require(alive(), "owned Wiki supervisor exited before scheduling")
            time.sleep(.2)
        raise ValueError("Full Wiki supervisor did not schedule its selected archives")

    def open_stock_wiki_worker(self, row, name, source, folder, collection, stock):
        entry = {"id": WIKI_WORKER, "kind": "oci", "container": name, "store": "wiki-oci"}
        require(not any(c in str(source.archive) + str(folder) for c in ",\r\n")
                and source.archive.resolve(strict=True) == source.archive
                and folder.resolve(strict=True) == folder, "noncanonical Wiki worker mounts")
        self.engine("create", "--interactive", "--name", name, "--label", f"{OWNER}={self.state['token']}",
                    "--pull=never", "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                    "--userns=keep-id:uid=10001,gid=10001", "--user=10001:10001", "--pids-limit=32",
                    "--cpus", ".5", "--cpu-shares", "128", "--memory", "512m", "--http-proxy=false", "--log-driver=k8s-file",
                    "--mount", f"type=bind,source={source.archive},target=/archive.zim,ro",
                    "--mount", f"type=bind,source={folder},target=/state,rw",
                    row["image"], "--desktop-stdio", "--zim", "/archive.zim", "--zim-sha256", source.digest,
                    "--archive-slug", source.slug, "--language", source.language, "--collection", collection,
                    "--generation-id", WIKI_E5_GENERATION, "--checkpoint", "/state/checkpoint.json",
                    "--embedding-api", "openai", "--vector-datatype", "float16", "--batch-size", str(stock["BATCH"]),
                    "--batch-delay", "0.15", "--checkpoint-every", "250", store="wiki-oci")
        return entry

    def run_stock_wiki_worker(self, row, source, folder, stock, qdrant, embed, stopped, log, *, on_contact):
        collection = "wikipedia_gen_" + WIKI_E5_GENERATION
        binding = stock["WikiEmbedding"](WIKI_E5_GENERATION, WIKI_E5_MODEL, WIKI_E5_SHA, "e5")
        tags = {"lang": source.language, "archive_sha256": source.digest, **binding.provenance()}
        points_path = f"/collections/{collection}/points"
        name = f"rc19-{self.state['token']}-wiki-{source.language}"
        self.deadline = time.monotonic() + 120
        entry = self.open_stock_wiki_worker(row, name, source, folder, collection, stock)
        filters = {"must": [{"key": key, "match": {"value": value}} for key, value in tags.items()]}

        def confirm():
            require(namespace() == self.netns, "Wiki worker left its activation namespace")

        def wiki_index(_target, selected, points=None):
            require(selected == (source.language, source.digest), "unselected Apple Wiki source")
            confirm()
            self.deadline = time.monotonic() + 120
            if points is None:
                count = self.qdrant_query(qdrant, "POST", points_path + "/count",
                                          data={"exact": True, "filter": filters})["count"]
                on_contact()
                return count
            require(1 <= len(points) <= stock["BATCH"]
                    and all(all(point["payload"].get(key) == value for key, value in tags.items()) for point in points),
                    "foreign Wiki point provenance")
            wire = json.dumps({"points": points}, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
            require(len(wire) <= stock["WIKI_BODY_LIMIT"], "Wiki points exceed the Apple packet bound")
            receipt = self.qdrant_query(qdrant, "PUT", points_path + "?wait=true", data={"points": points})
            require(receipt.get("status") == "completed", "owned Qdrant did not finish its Wiki upsert")
            on_contact()

        pump = stock["StockPump"]()
        pump.stop, pump.batch = stopped, Lock()
        pump.engine = SimpleNamespace(wiki_index=wiki_index)
        pump._scope = lambda _source: (collection, binding, 384, "float16", embed["port"], confirm)
        timings = {"qdrant_counts": 0, "qdrant_upserts": 0, "acked_rows": 0}
        child = subprocess.Popen([*self.engine_prefix("wiki-oci"), "start", "--attach", "--interactive", name],
                                 cwd=self.root, env=self.systemd_podman_env(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=log, start_new_session=True)
        try:
            pump._pump(child, None, source, collection, timings)
        except ValueError as error:
            if not (stopped.is_set() and str(error) == "Wiki indexing is stopping"):
                raise
        finally:
            self.deadline = time.monotonic() + 45
            if (self.container_status(entry) or ("", None))[0] == "running":
                self.engine("stop", "--time", "3", name, store="wiki-oci")
            child.stdin.close()
            child.stdout.close()
            child.wait(timeout=12)
        if stopped.is_set():
            return None
        checkpoint = read_json(folder / "checkpoint.json", limit=1 << 20)
        total = wiki_index(None, (source.language, source.digest))
        require(checkpoint["zim_sha256"] == source.digest and checkpoint["index_generation"] == WIKI_E5_GENERATION
                and checkpoint["initial_start_id"] == 0 and checkpoint["complete"] is True
                and checkpoint["total_entries"] == checkpoint["next_entry_id"]
                and checkpoint["indexed"] == total > 0, "selected Wiki archive did not reconcile after completion")
        return {"role_language": source.language, "archive_sha256": source.digest, "points": total,
                "entries": checkpoint["total_entries"], "complete": True}

    def supervise_wiki(self, rows):
        saved = read_json(self.root / JOURNAL)
        require(saved["identity"] == self.state["identity"] and saved["namespace"] == self.netns
                and self.state["identity"]["scope"] == "full", "foreign Wiki supervisor invocation")
        self.state = saved
        require(owned_proc(os.getpid(), self.state["token"] + "-" + WIKI_WORKER), "unowned Wiki supervisor")
        self.qdrant_key = os.environ.get("QDRANT_API_KEY", "")
        require(re.fullmatch("[0-9a-f]{64}", self.qdrant_key) is not None, "missing private Wiki DB authorization")
        by_id = {row["id"]: row for row in rows}
        qdrant, embed, worker = by_id["qdrant"], by_id[WIKI_E5_ROLE], by_id[WIKI_WORKER]
        stopped = Event()
        signal.signal(signal.SIGTERM, lambda *_: stopped.set())
        status = {"identity": self.state["identity"], "selection": worker["archives"], "archives": []}

        def mark(phase):
            status["status"] = phase
            write_journal(self.root, status, WIKI_WORKER_STATE)

        try:
            stock = self.load_apple_wiki_transport()
            generation = "wikipedia_gen_" + WIKI_E5_GENERATION
            collections = self.qdrant_query(qdrant, "GET", "/collections")
            names = {item["name"] for item in collections["collections"]}
            if self.full_resume:
                require({WIKI_EN_COLLECTION, generation} <= names, "original Full Wiki collections are missing")
                info = self.qdrant_query(qdrant, "GET", "/collections/" + generation)
                vector = info["config"]["params"]["vectors"]
                require(vector["size"] == 384 and vector["datatype"] == "float16" and vector["distance"] == "Cosine",
                        "retained multilingual Wiki vector profile changed")
            else:
                require(names == {WIKI_EN_COLLECTION},
                        "Full Wiki requires only the independently proved English snapshot at first activation")
                self.qdrant_query(qdrant, "PUT", "/collections/" + generation,
                                  data={"vectors": {"size": 384, "distance": "Cosine", "datatype": "float16", "on_disk": True},
                                        "hnsw_config": {"on_disk": True}, "on_disk_payload": True})
            mark("scheduled")
            def contacted():
                if status["status"] == "scheduled":
                    mark("indexing")

            scope = self.state_root / WIKI_WORKER
            for role in worker["archives"]:
                if stopped.is_set():
                    break
                lang = role.removeprefix("wiki-")
                source = stock["Source"](self.asset(role), lang, self.manifest["assets"][role]["sha256"])
                folder = scope / lang
                if self.full_resume:
                    result = self.retained_wiki_checkpoint(qdrant, source, folder, stock)
                    if result is not None:
                        status["archives"].append(result)
                        continue
                    if folder.exists():
                        owned_state_dir(folder)
                    else:
                        folder.mkdir(mode=0o700)
                else:
                    folder.mkdir(mode=0o700)
                with (self.root / "logs" / f"wiki-{lang}.log").open("xb") as log:
                    result = self.run_stock_wiki_worker(worker, source, folder, stock, qdrant, embed, stopped, log,
                                                        on_contact=contacted)
                if result is not None:
                    status["archives"].append(result)
            mark("stopped" if stopped.is_set() else "complete")
        except Exception as error:
            status["first_failure"] = type(error).__name__
            mark("failed")
            raise

    def retained_wiki_checkpoint(self, qdrant, source, folder, stock):
        # Apple skips a completed archive only when its checkpoint and exact
        # Qdrant provenance agree. A partial archive keeps its original cursor.
        collection = "wikipedia_gen_" + WIKI_E5_GENERATION
        binding = stock["WikiEmbedding"](WIKI_E5_GENERATION, WIKI_E5_MODEL, WIKI_E5_SHA, "e5")
        tags = {"lang": source.language, "archive_sha256": source.digest, **binding.provenance()}
        filters = {"must": [{"key": key, "match": {"value": value}} for key, value in tags.items()]}
        count = self.qdrant_query(qdrant, "POST", f"/collections/{collection}/points/count",
                                  data={"exact": True, "filter": filters}, timeout=60)["count"]
        path = folder / "checkpoint.json"
        if not os.path.lexists(path):
            require(count == 0, "retained Wiki points have no checkpoint")
            return None
        owned_state_dir(folder)
        require(not path.is_symlink(), "retained Wiki checkpoint is not canonical")
        saved = read_json(path, limit=1 << 20)
        require(saved.get("archive_slug") == source.slug and saved.get("zim_sha256") == source.digest
                and saved.get("collection") == collection and saved.get("index_generation") == WIKI_E5_GENERATION
                and saved.get("initial_start_id") == 0 and saved.get("vector_datatype") == "float16"
                and type(saved.get("complete")) is bool
                and all(type(saved.get(key)) is int for key in ("indexed", "next_entry_id", "total_entries"))
                and 0 <= saved["indexed"] <= saved["next_entry_id"] <= saved["total_entries"]
                and count >= saved["indexed"], "retained Wiki checkpoint or points differ from signed provenance")
        if saved["complete"]:
            require(saved["next_entry_id"] == saved["total_entries"] and count == saved["indexed"] > 0,
                    "completed Wiki checkpoint and exact points differ")
            return {"role_language": source.language, "archive_sha256": source.digest, "points": count,
                    "entries": saved["total_entries"], "complete": True}
        return None

    def start(self, rows):
        if self.state["identity"]["scope"] == "full":
            self.selected_openclaw_model()
        self.prepare(rows)
        if self.state["identity"]["scope"] == "full":
            self.installation_credentials()
            self.prepare_memory_network()
            if self.n8n_mode == "enrolled":
                self.prepare_enrolled_n8n(rows)
        else:
            self.module_secret = secrets.token_hex(32)
            self.qdrant_key = secrets.token_hex(32)
        ports = {row["id"]: row["port"] for row in rows}
        checks, entries = {}, {}
        special = lambda row: self.special_probe(row, entries[row["id"]])
        for row in rows:
            name = row["id"]
            require(time.monotonic() < self.deadline and namespace() == self.netns, "activation time or namespace changed")
            for port in service_ports(row):
                free_port(port)
            background_wiki = name == WIKI_WORKER and row["probe"] == "scheduled"
            native = name in NATIVE or name == CODER or background_wiki
            entry = {"id": name, "kind": "native"} if native else {
                "id": name, "kind": "oci", "container": "rc19-" + self.state["token"] + "-" + name,
            }
            if name == OPENCLAW:
                entry["store"] = OPENCLAW_STORE
            self.state["entries"].append(entry)
            entries[name] = entry
            write_journal(self.root, self.state)
            args = [self.expand(value, row, ports) for value in row["argv"]]
            env = {key: self.expand(value, row, ports) for key, value in row["env"].items()}
            with (self.root / "logs" / f"{name}.log").open("xb") as log:
                if name == CODER:
                    checks[name] = self.start_coder(row, entry, ports, log)
                elif background_wiki:
                    checks[name] = self.start_wiki_worker(entry, log)
                elif name in {ARCHIVARIUS, DATACLERK}:
                    checks[name] = self.start_store_bridge(row, entry, log, ports)
                elif native:
                    checks[name] = self.native(row, entry, args, self.env | env, log)
                elif name == MEDIA_LIBRARY:
                    checks[name] = self.start_media_library(row, entry, args, env, log)
                elif name == OPENCLAW:
                    checks[name] = self.start_openclaw(row, entry, args, env, log)
                elif name == N8N_ENGINE:
                    checks[name] = self.container(row, entry, args, env, log,
                                                  secrets_env={"N8N_ENCRYPTION_KEY": self.n8n_key})
                else:
                    checks[name] = self.container(row, entry, args, env, log)
            if name == "qdrant":
                proof = self.restore_english_wiki(row, checks[name], restore=not self.resuming)
                with (self.root / "logs/qdrant-english-restore.json").open("x", encoding="utf-8") as log:
                    json.dump(proof, log, sort_keys=True)
            elif background_wiki:
                self.wiki_worker_scheduled(checks[name], 60)
            elif name == "module-geo":
                digest = self.geo_ready(row, checks[name])
                with (self.root / "logs/geo-generation-ready.json").open("x", encoding="utf-8") as log:
                    json.dump({"content_sha256": digest}, log, sort_keys=True)
            elif name == ARCHIVARIUS:
                self.archivarius_ready(row, checks[name], 60)
            elif name == DATACLERK:
                probe(row, min(self.deadline, time.monotonic() + 60), checks[name], None, status=204)
            elif name == PROTOCOLIST_API:
                probe(row, min(self.deadline, time.monotonic() + 90), checks[name], None, fields=PROTOCOLIST_READY)
            elif name == MEMORY:
                self.memory_ready(row, min(self.deadline, time.monotonic() + 90), checks[name])
            elif self.n8n_mode == "enrolled" and name in {N8N_ENGINE, N8N_BRIDGE}:
                self.n8n_ready(row, entry, min(self.deadline, time.monotonic() + 90), checks[name])
            elif self.n8n_mode == "admin" and name == N8N_ENGINE:
                self.n8n_admin_ready(row, min(self.deadline, time.monotonic() + 90), checks[name])
            elif name in UNENROLLED_HEADERS:
                probe(row, min(self.deadline, time.monotonic() + 60), checks[name], None, status=204,
                      headers={UNENROLLED_HEADERS[name]: "unenrolled"})
            else:
                probe(row, min(self.deadline, time.monotonic() + 90), checks[name], special)
        for row in rows:
            if row["id"] == "qdrant":
                require(checks["qdrant"](), "owned Qdrant exited during startup")
                self.qdrant_query(row, "GET", "/collections")
            elif row["id"] == "module-geo":
                self.geo_ready(row, checks[row["id"]])
            elif row["id"] == WIKI_WORKER and row["probe"] == "scheduled":
                self.wiki_worker_scheduled(checks[row["id"]], 5)
            elif row["id"] == ARCHIVARIUS:
                self.archivarius_ready(row, checks[row["id"]], 5)
            elif row["id"] == DATACLERK:
                probe(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]], None, status=204)
            elif row["id"] == PROTOCOLIST_API:
                probe(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]], None, fields=PROTOCOLIST_READY)
            elif row["id"] == MEMORY:
                self.memory_ready(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]])
            elif self.n8n_mode == "enrolled" and row["id"] in {N8N_ENGINE, N8N_BRIDGE}:
                self.n8n_ready(row, entries[row["id"]], min(self.deadline, time.monotonic() + 5), checks[row["id"]])
            elif self.n8n_mode == "admin" and row["id"] == N8N_ENGINE:
                self.n8n_admin_ready(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]])
            elif row["id"] in UNENROLLED_HEADERS:
                probe(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]], None, status=204,
                      headers={UNENROLLED_HEADERS[row["id"]]: "unenrolled"})
            else:
                probe(row, min(self.deadline, time.monotonic() + 5), checks[row["id"]], special)
        return sorted(checks)

    def stop(self, rows):
        path = self.root / JOURNAL
        if not path.exists():
            return
        stored = read_json(path)
        require(stored["identity"] == self.state["identity"] and stored["namespace"] == self.netns,
                "journal owner or network namespace differs")
        if "mount_namespace" in stored:
            require(stored["mount_namespace"] == full_mount_identity(self.root, fresh=False),
                    "the retained Full mount namespace differs from the start")
        self.state = stored
        for entry in reversed(self.state["entries"]):
            if entry.get("stopped"):
                continue
            if entry["kind"] == "native":
                wiki = entry["id"] == WIKI_WORKER
                # The Vulkan runtime may need longer to drain and release GPU memory.
                # Like the Wiki worker, wait for the owned process to exit normally.
                grace_ms = 60_000 if wiki or entry["id"] == "vulkan" else 10_000
                stop_native(entry, self.state["token"] + "-" + entry["id"], grace_ms)
                if wiki and (self.storage_root / "wiki-oci").is_dir():
                    for lang in ("ru", "zh"):
                        owned = {"container": f"rc19-{self.state['token']}-wiki-{lang}", "store": "wiki-oci"}
                        if (self.container_status(owned) or ("", None))[0] == "running":
                            self.engine("stop", "--time", "3", owned["container"], store="wiki-oci")
                    require(not self.engine("ps", "--format", "{{.ID}}", store="wiki-oci").stdout.strip(),
                            "Wiki worker still running in the owned store")
                if entry["id"] == CODER + "-worker" and (self.storage_root / "coder-oci").is_dir():
                    running = self.engine("ps", "--format", "{{.ID}}", store="coder-oci").stdout.strip()
                    require(not running, "Coder job still running in the owned store; refusing to discard state")
            else:
                status = (self.container_status(entry) or ("absent", None))[0]
                # An interrupted podman run can leave an initialized container
                # (created init process, but application not started). Stop it
                # through the same owned Podman path before checking retirement.
                if status in {"running", "initialized"}:
                    self.engine("stop", "--time", "10", entry["container"], store=entry.get("store", "oci"))
                    status = (self.container_status(entry) or ("absent", None))[0]
                require(status in {"exited", "stopped", "created", "configured", "absent"},
                        "owned OCI service did not stop")
            entry["stopped"] = True
            write_journal(self.root, self.state)
        ports = sorted({port for row in rows for port in service_ports(row)})
        wait_for_stopped_ports(ports, min(self.deadline, time.monotonic() + STOP_PORT_GRACE_SECONDS))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "resume", "stop", "wiki-supervise", "mediaman-supervise", "openclaw-supervise"))
    for key in ("prepared", "runtime", "run-id", "scope", "model", "manifest-sha256"):
        parser.add_argument("--" + key, required=True)
    args = parser.parse_args()
    try:
        os.umask(0o077)
        netns = namespace()
        prepared, runtime = Path(args.prepared), Path(args.runtime)
        identity = {"release": RELEASE, "prepared": str(prepared), "scope": args.scope, "model": args.model,
                    "manifest_sha256": args.manifest_sha256, "run_id": args.run_id}
        require(runtime.name == args.run_id and runtime.resolve(strict=True) == runtime
                and runtime.stat().st_uid == os.geteuid() and stat.S_IMODE(runtime.stat().st_mode) == 0o700,
                "expected an owned runtime directory")
        journal = read_json(runtime / "activation.json")
        phases = {"start": {"starting"}, "resume": {"resuming"}, "stop": {"stopping"}, "wiki-supervise": {"starting", "resuming", "active"},
                  "mediaman-supervise": {"starting", "resuming", "active"}, "openclaw-supervise": {"starting", "resuming", "active"}}
        require(journal["identity"] == identity and journal["phase"] in phases[args.action],
                "activation coordinator identity does not match")
        manifest = read_json(prepared / MANIFEST, digest=args.manifest_sha256)
        plan = read_json(prepared / PLAN, digest=manifest["assets"]["amd-service-plan"]["sha256"])
        rows = validate_plan(plan, manifest, args.scope, args.model)
        resume_state = (resume_state_root(runtime, identity, journal, verify_completion=args.action == "resume")
                        if "resumed_from" in journal else None)
        driver = Driver(runtime, prepared, manifest, identity, netns, resume_state=resume_state)
        if args.action in {"start", "resume"}:
            driver.n8n_mode = journal.get("n8n_mode", "unenrolled")
            require(driver.n8n_mode in {"unenrolled", "admin", "enrolled"}
                    and (identity["scope"] == "full" or driver.n8n_mode == "unenrolled"), "invalid n8n activation mode")
            if driver.n8n_mode == "enrolled":
                require(args.action == "resume", "enrollment requires a stopped Full")
                driver.n8n_enrollment = read_n8n_config(runtime / "n8n-config.private.json")
        if args.action == "wiki-supervise":
            driver.supervise_wiki(rows)
            return
        if args.action == "mediaman-supervise":
            driver.supervise_mediaman(rows)
            return
        if args.action == "openclaw-supervise":
            driver.supervise_openclaw(rows)
            return
        healthy = driver.start(rows) if args.action != "stop" else []
        if args.action == "stop":
            driver.stop(rows)
            if args.scope == "full" and journal.get("first_failure") is None:
                driver.assert_full_stores_idle()
                write_journal(runtime, full_storage_identity(driver.state_root), "full-storage.json")
                write_journal(runtime, full_oci_identity(driver.storage_root), "full-oci.json")
        print(json.dumps({"schema": PROTOCOL, "identity": identity, "healthy_services": healthy,
                          "result": "stopped" if args.action == "stop" else "ready"}))
    except (OSError, ValueError, KeyError, TypeError, RuntimeError, subprocess.SubprocessError, tarfile.TarError, sqlite3.Error) as err:
        parser.exit(2, f"AMD service driver refused: {err}\n")


if __name__ == "__main__":
    main()

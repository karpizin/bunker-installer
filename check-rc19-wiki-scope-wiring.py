#!/usr/bin/env python3
"""Verify the RC19 Basic and Full Kiwix bindings without running acceptance."""

import argparse
import http.client
import json
import os
from pathlib import Path
import runpy
import time
import xml.etree.ElementTree as ET
from urllib.parse import quote


HERE = Path(__file__).parent
D = runpy.run_path(str(HERE / "amd395-rc19-activation-driver.py"))
I = runpy.run_path(str(HERE / "install-amd-rc19.py"))
ARTICLES = {"wiki-en": "Nikola_Tesla", "wiki-ru": "\u041c\u043e\u0441\u043a\u0432\u0430",
            "wiki-zh": "\u5317\u4eac"}


def get(port, path, limit, *, redirect=False):
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
    try:
        client.request("GET", path)
        response = client.getresponse()
        if redirect and response.status in (301, 302, 307, 308):
            target = response.getheader("Location", "")
            D["require"](target.startswith("/content/") and not target.startswith("//"),
                         "Kiwix redirect is not local to the offline catalog")
            return get(port, target, limit)
        D["require"](response.status == 200, f"Kiwix returned HTTP {response.status} for the local fixture")
        raw = response.read(limit + 1)
        D["require"](0 < len(raw) <= limit, "Kiwix response size is outside the component check")
        return raw
    finally:
        client.close()


def check_scope(runtime, media, manifest, scope, image, namespace):
    runtime.mkdir(mode=0o700)
    driver = D["Driver"](runtime, media, manifest, {"scope": scope, "component": "kiwix"}, namespace)
    roles = {"wiki-en"} if scope == "basic" else D["WIKI_ROLES"]
    mounts = D["wiki_bindings"](manifest["assets"], roles, scope)
    row = {"id": "kiwix", "port": 18081, "probe": D["WIKI_PROBE"], "entrypoint": D["WIKI_ENTRY"],
           "image": image, "uid": 65532, "gid": 65532, "mounts": mounts}
    for key in ("HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "TMPDIR"):
        Path(driver.env[key]).mkdir(mode=0o700)
    (runtime / "logs").mkdir(mode=0o700)
    D["free_port"](row["port"])
    rootless = driver.engine("info", "--format", "{{.Host.Security.Rootless}}")
    D["require"](rootless.stdout.strip() == "true", "expected a private rootless runtime")
    driver.load_service_image("kiwix", driver.asset("kiwix"), image)
    image_info = driver.engine("image", "inspect", "--format", "{{.Id}} {{.Os}} {{.Architecture}}", image).stdout.split()
    D["require"](image_info in ([image, "linux", "amd64"], [image[7:], "linux", "amd64"]), "wrong image loaded")
    entry = {"id": "kiwix", "kind": "oci", "container": "rc19-" + driver.state["token"] + "-kiwix"}
    driver.state["entries"].append(entry)
    D["write_journal"](runtime, driver.state)
    try:
        with (runtime / "logs/start.log").open("xb") as log:
            argv = ["--port", str(row["port"]), *(mount["target"] for mount in mounts)]
            alive = driver.container(row, entry, argv, {}, log)
        D["probe"](row, min(driver.deadline, time.monotonic() + 40), alive, None)
        xml = get(row["port"], row["probe"], 1 << 20)
        (runtime / "logs/catalog.xml").write_bytes(xml)
        entries = ET.fromstring(xml).findall("{*}entry")
        paths = {link.attrib["href"] for item in entries for link in item.findall("{*}link")
                 if link.attrib.get("type") == "text/html"}
        expected = {mount["source"][6:]: "/content/" + Path(mount["target"]).stem for mount in mounts}
        D["require"](paths == set(expected.values()) and len(entries) == len(expected),
                     "Kiwix catalog does not contain exactly the selected archives")
        checked = []
        for role, book in expected.items():
            if role in ARTICLES:
                article = ARTICLES[role]
                raw = get(row["port"], f"{book}/{quote(article)}", 8 << 20, redirect=True)
                D["require"](article.replace("_", " ").encode() in raw,
                             f"local fixture article did not contain its title: {role}")
                checked.append(role)
    finally:
        driver.stop([row])
    return {"scope": scope, "archives": len(entries), "article_roles": sorted(checked), "port_freed": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("media", "runtime", "input-readback", "staging-receipt"):
        parser.add_argument("--" + option, type=Path, required=True)
    args = parser.parse_args()
    media = args.media.resolve(strict=True)
    runtime = args.runtime.resolve(strict=True)
    namespace = D["namespace"]()
    D["require"](runtime.stat().st_uid == os.geteuid() and runtime.stat().st_mode & 0o777 == 0o700
                 and not runtime.is_relative_to(media) and not any(runtime.iterdir()),
                 "expected a private, empty component runtime outside the media")
    pins = D["read_json"](args.input_readback)
    receipt = D["read_json"](args.staging_receipt)
    for envelope in (pins, receipt):
        D["require"]((envelope.get("release"), envelope.get("target")) == (D["RELEASE"], "linux/amd64"),
                     "wrong staging identity for RC19")
    rows = {r["role"]: r for r in pins["rows"]}
    D["require"](len(rows) == len(pins["rows"]), "duplicate intake role")
    assets = {}
    for role in sorted(D["WIKI_ROLES"] | {"kiwix"}):
        row = rows[role]
        D["require"](row["status"] == "matched" and row["sha256"] == row["observed_sha256"],
                     f"unverified staged asset: {role}")
        candidate = dict(row, path=receipt["assets"][role])
        I["verify_asset"](media, candidate)
        assets[role] = candidate
    manifest = {"assets": assets, "activation": {"profiles": {
        scope: {"timeout_seconds": 150} for scope in ("basic", "full")}}}
    results = [check_scope(runtime / scope, media, manifest, scope, rows["kiwix"]["oci_config_digest"], namespace)
               for scope in ("basic", "full")]
    print(json.dumps({"result": "pass", "kind": "kiwix-profile-wiring-component",
                      "installed_acceptance": False, "checks": results}, sort_keys=True))


if __name__ == "__main__":
    main()

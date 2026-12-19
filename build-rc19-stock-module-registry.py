#!/usr/bin/env python3
"""Build a draft AMD registry asset using exact stock Apple module definitions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy


D = runpy.run_path(str(Path(__file__).with_name("amd395-rc19-activation-driver.py")))


def build(definitions, aura_unenrolled):
    rows = {}
    for role in D["STOCK_GATEWAY_ROUTES"]:
        filename = "module.unenrolled.yaml" if role == "n8n" else "module.yaml"
        path = aura_unenrolled if role == "aura-home" else definitions / role / filename
        raw = path.read_bytes()
        rows[role] = {"sha256": sha256(raw).hexdigest(), "text": raw.decode("utf-8")}
    raw = (definitions / "n8n" / "module.yaml").read_bytes()
    document = {"schema": D["REGISTRY_SCHEMA"], "modules": rows,
                "n8n_enrolled": {"sha256": sha256(raw).hexdigest(), "text": raw.decode("utf-8")}}
    dummy_ports = {service: 18080 + i for i, (service, _, _) in enumerate(D["STOCK_GATEWAY_ROUTES"].values())}
    D["render_module_registry"](document, dummy_ports)
    return document


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--definitions", type=Path, required=True)
    parser.add_argument("--aura-unenrolled", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    output = json.dumps(build(args.definitions, args.aura_unenrolled), ensure_ascii=True, sort_keys=True) + "\n"
    if args.output is None:
        print(output, end="")
    else:
        with args.output.open("x", encoding="ascii", newline="\n") as stream:
            stream.write(output)

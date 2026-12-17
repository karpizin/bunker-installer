#!/usr/bin/env python3
"""Export the reviewed Apple OpenClaw relay unchanged apart from its import."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy


ROOT = Path(__file__).parent
WIKI_EXPORT = runpy.run_path(str(ROOT / "build-rc19-apple-wiki-transport.py"))
SOURCE = "bunker_macos_full_openclaw.py"
SOURCE_SHA = "8975d5a6f82b630660c63c366ea526a5262903ff8a25e1a3fb4f6337e410305d"
GENERATE = "bunker_macos_full_generation.py"
IMPORT = "from bunker_macos_full_generation import require"


def export(install):
    ast = WIKI_EXPORT["ast"]
    block, named = WIKI_EXPORT["block"], WIKI_EXPORT["named"]
    raw, generation = (install / SOURCE).read_bytes(), (install / GENERATE).read_bytes()
    if sha256(raw).hexdigest() != SOURCE_SHA or sha256(generation).hexdigest() != WIKI_EXPORT["PINS"][GENERATE]:
        raise ValueError("OpenClaw transport differs from reviewed Apple RC19 sources")
    source, support = raw.decode("utf-8"), generation.decode("utf-8")
    if source.count(IMPORT) != 1:
        raise ValueError("unexpected Apple transport import")
    required = block(support, named(ast.parse(support), "require"))
    output = ("# Generated from the pinned Apple RC19 OpenClaw transport.\n"
              + source.replace(IMPORT, "class GenerationError(ValueError):\n    pass\n\n\n" + required))
    ast.parse(output)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-install", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    output = export(args.apple_install)
    if args.output is None:
        print(output, end="")
    else:
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(output)

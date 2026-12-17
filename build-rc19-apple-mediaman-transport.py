#!/usr/bin/env python3
"""Export the reviewed stock Apple Media Library embedding transport."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy


ROOT = Path(__file__).parent
WIKI_EXPORT = runpy.run_path(str(ROOT / "build-rc19-apple-wiki-transport.py"))
SOURCE = "bunker_macos_full_media_library.py"
SOURCE_SHA = "76650de525b34e86e03bdbf0b40e4534cb1b88e210c6467c4a8103dbaeadbccc"
GENERATE = "bunker_macos_full_generation.py"
IMPORT = "from bunker_macos_full_generation import require"


def export(install):
    ast = WIKI_EXPORT["ast"]
    block, named = WIKI_EXPORT["block"], WIKI_EXPORT["named"]
    raw = (install / SOURCE).read_bytes()
    generation = (install / GENERATE).read_bytes()
    if sha256(raw).hexdigest() != SOURCE_SHA or sha256(generation).hexdigest() != WIKI_EXPORT["PINS"][GENERATE]:
        raise ValueError("Media Library transport differs from reviewed Apple RC19 sources")
    source, support = raw.decode("utf-8"), generation.decode("utf-8")
    required = block(support, named(ast.parse(support), "require"))
    if source.count(IMPORT) != 1:
        raise ValueError("unexpected Apple transport import")
    # Keep both the guest and its native relay byte-for-byte; only replace the Mac-side import.
    output = ("# Generated from the pinned Apple RC19 Media Library transport.\n"
              + source.replace(IMPORT, "class GenerationError(ValueError):\n    pass\n\n\n" + required))
    ast.parse(output)
    return output


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apple-install", type=Path, required=True)
    args = parser.parse_args()
    print(export(args.apple_install), end="")

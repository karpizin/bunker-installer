import hashlib
from pathlib import Path
import runpy
from unittest.mock import patch

import pytest


ROOT = Path(__file__).resolve().parents[1]
TRANSPORT = runpy.run_path(str(ROOT / "build-rc19-apple-mediaman-transport.py"))


def digest(value):
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def test_export_preserves_the_original_functions_and_checks_both_source_pins(tmp_path):
    source_path = tmp_path / TRANSPORT["SOURCE"]
    generation_path = tmp_path / TRANSPORT["GENERATE"]
    guest = 'GUEST = """guest stays unchanged\n"""\n'
    relay = "def response(value):\n    require(value == 1, 'bad request')\n    return value + 1\n"
    source = TRANSPORT["IMPORT"] + "\n\n" + guest + "\n" + relay
    generation = "def require(ok, error):\n    if not ok:\n        raise GenerationError(error)\n"
    source_path.write_text(source)
    generation_path.write_text(generation)
    with patch.dict(TRANSPORT["export"].__globals__, SOURCE_SHA=digest(source)), patch.dict(
        TRANSPORT["WIKI_EXPORT"]["PINS"], {generation_path.name: digest(generation)}
    ):
        output = TRANSPORT["export"](tmp_path)
        assert guest in output and relay in output
        assert TRANSPORT["IMPORT"] not in output
        namespace = {}
        exec(compile(output, "mediaman-transport-fixture", "exec"), namespace)
        assert namespace["response"](1) == 2
        with pytest.raises(ValueError, match="bad request"):
            namespace["response"](0)
        for path, content in ((source_path, source), (generation_path, generation)):
            path.write_text(content + "# drift\n")
            with pytest.raises(ValueError, match="differs from reviewed Apple RC19 sources"):
                TRANSPORT["export"](tmp_path)
            path.write_text(content)

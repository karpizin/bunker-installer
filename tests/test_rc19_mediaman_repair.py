import io
from pathlib import Path
import runpy
import tarfile

import pytest


ROOT = Path(__file__).resolve().parents[1]
R = runpy.run_path(str(ROOT / "repair-rc19-mediaman-carrier.py"))


def entry(path, mode, kind=tarfile.REGTYPE, body=None):
    info = tarfile.TarInfo(path)
    info.mode, info.type, info.size = mode, kind, len(body or b"")
    return info, body


def test_overlay_preserves_bytes_and_uid_without_service_write():
    root = R["ROOT"]
    source = b"from .api import app\n"
    entries = {
        root: entry(root, 0o700, tarfile.DIRTYPE),
        root + "/__init__.py": entry(root + "/__init__.py", 0o600, body=source),
    }
    raw, receipt = R["permissions_layer"](entries)
    with tarfile.open(fileobj=io.BytesIO(raw)) as archive:
        directory, init = archive.getmembers()
        assert (directory.uid, directory.gid, directory.mode) == (0, 10001, 0o750)
        assert (init.uid, init.gid, init.mode) == (0, 10001, 0o640)
        assert archive.extractfile(init).read() == source
    assert receipt[init.name]["mode_before"] == "0o600"
    assert entries[init.name][0].mode == 0o600


@pytest.mark.parametrize("path,mode", [("app/private", 0o600), ("app/mediaman/api.py", 0o4600)])
def test_overlay_refuses_outside_and_special_bits(path, mode):
    with pytest.raises(ValueError, match="unexpected Media Library source entry"):
        R["permissions_layer"]({path: entry(path, mode, body=b"payload")})

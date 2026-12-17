from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "check-rc19-wiki-index-capacity.py"


def test_diagnostic_cli_does_not_require_a_disk_budget(tmp_path):
    missing = tmp_path / "not-present"
    result = subprocess.run(
        [sys.executable, "-B", str(SCRIPT), "--media", str(missing), "--runtime", str(missing),
         "--input-readback", str(missing), "--apple-transport", str(missing),
         "--apple-transport-sha256", "0" * 64, "--phase-seconds", "30"],
        capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 1
    assert "FileNotFoundError" in result.stderr
    assert "the following arguments are required" not in result.stderr

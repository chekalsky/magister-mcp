"""Verify the checked-in source and notices without network access."""

import hashlib
import json
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory


def verify(directory: Path, expected: dict, *, installed: bool) -> None:
    for filename, record in expected.items():
        checksum = (
            record.get("installed_sha256", record["sha256"]) if installed else record["sha256"]
        )
        if hashlib.sha256((directory / filename).read_bytes()).hexdigest() != checksum:
            raise SystemExit(f"Vendored file checksum mismatch: {filename}")


def main() -> None:
    root = Path(__file__).resolve().parents[1]
    vendor = root / "src/magister_mcp/_vendor"
    manifest = json.loads((vendor / "upstream.json").read_text(encoding="utf-8"))
    expected = manifest["files"]
    actual = {path.name for path in vendor.iterdir() if path.is_file()}
    if actual != set(expected) | {"__init__.py", "upstream.json"}:
        raise SystemExit("The vendored file list differs from the manifest")
    verify(vendor, expected, installed=True)
    if patches := manifest["patches"]:
        with TemporaryDirectory() as working:
            copy = Path(working)
            for name in expected:
                shutil.copyfile(vendor / name, copy / name)
            for patch in reversed(patches):
                subprocess.run(
                    ["git", "apply", "--reverse", str(root / patch)], cwd=copy, check=True
                )
            verify(copy, expected, installed=False)
            for patch in patches:
                subprocess.run(["git", "apply", str(root / patch)], cwd=copy, check=True)
            verify(copy, expected, installed=True)
    print(f"Verified {len(expected)} vendored files and the patch series.")


if __name__ == "__main__":
    main()

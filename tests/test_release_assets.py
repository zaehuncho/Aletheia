import hashlib
import json

import pytest

from tools.prepare_release_assets import APP_PACKAGE, stage


def test_release_staging_uses_current_assets_and_preserves_dependency_edges(tmp_path):
    version = json.loads(APP_PACKAGE.read_text(encoding="utf-8"))["version"]
    bundle = tmp_path / "bundle"
    installer_names = (f"Aletheia_{version}_x64_en-US.msi", f"Aletheia_{version}_x64-setup.exe")
    for directory, name in zip(("msi", "nsis"), installer_names, strict=True):
        (bundle / directory).mkdir(parents=True)
        (bundle / directory / name).write_bytes(name.encode("ascii"))
        (bundle / directory / ("old-" + name)).write_bytes(b"old build")

    native_root = f"path+file:///C:/build/rust/aletheia-app#aletheia-app@{version}"
    native_core = f"path+file:///C:/build/rust/aletheia-core#{version}"
    frontend_root = f"aletheia-app@{version}"

    def inventory(name, root, dependency):
        path = tmp_path / name
        path.write_text(json.dumps({
            "bomFormat": "CycloneDX", "specVersion": "1.5",
            "metadata": {"component": {"name": "aletheia-app", "version": version, "bom-ref": root}},
            "components": [{"name": "aletheia-core", "version": version, "bom-ref": dependency}],
            "dependencies": [{"ref": root, "dependsOn": [dependency]}],
        }), encoding="utf-8")
        return path

    native = inventory("native-raw.json", native_root, native_core)
    frontend = inventory("frontend-raw.json", frontend_root, "frontend-package")
    output = tmp_path / "staged"
    stage(bundle, native, frontend, output)
    lines = (output / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines()
    names = {*installer_names, "native.cdx.json", "frontend.cdx.json"}
    assert {path.name for path in output.iterdir()} == names | {"SHA256SUMS.txt"}
    assert lines == [
        f"{hashlib.sha256((output / name).read_bytes()).hexdigest()}  {name}" for name in sorted(names)
    ]
    raw = (output / "native.cdx.json").read_text(encoding="utf-8")
    assert "C:/build" not in raw
    bom = json.loads(raw)
    assert bom["dependencies"] == [{
        "ref": bom["metadata"]["component"]["bom-ref"], "dependsOn": [bom["components"][0]["bom-ref"]],
    }]
    assert bom["components"][0]["purl"] == f"pkg:cargo/aletheia-core@{version}"
    assert json.loads((output / "frontend.cdx.json").read_text(encoding="utf-8"))["dependencies"][0]["ref"] == frontend_root

    with pytest.raises(FileExistsError):
        stage(bundle, native, frontend, output)
    assert (output / "SHA256SUMS.txt").read_text(encoding="ascii").splitlines() == lines

    broken = json.loads(native.read_text(encoding="utf-8"))
    broken["dependencies"][0]["dependsOn"] = ["missing-component"]
    native.write_text(json.dumps(broken), encoding="utf-8")
    with pytest.raises(ValueError, match="unknown SBOM dependency target"):
        stage(bundle, native, frontend, tmp_path / "failed")
    assert not (tmp_path / "failed").exists()

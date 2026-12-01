import json
from pathlib import Path
import tomllib

from tools.prepare_release_assets import APP_PACKAGE, stage

MANIFEST = Path(__file__).resolve().parents[1] / "release/artifacts.toml"
MAX_MANIFEST_BYTES = 256 * 1024
MAX_ARTIFACTS = 512
WINDOWS = "x86_64-pc-windows-msvc"


def manifest():
    with MANIFEST.open("rb") as source:
        raw = source.read(MAX_MANIFEST_BYTES + 1)
    assert len(raw) <= MAX_MANIFEST_BYTES
    document = tomllib.loads(raw.decode("utf-8"))
    assert document["format"] == "aletheia-release-manifest"
    assert type(document["schema_version"]) is int
    assert document["schema_version"] == 1
    rows = document["artifact"]
    assert isinstance(rows, list) and 0 < len(rows) <= MAX_ARTIFACTS
    assert len({row["name"] for row in rows}) == len(rows)
    for row in rows:
        assert {"name", "kind", "target", "channel", "signing_required"} <= row.keys()
        for field in ("name", "kind", "target", "channel"):
            assert isinstance(row[field], str) and row[field].strip()
        assert not any(separator in row["name"] for separator in "/\\:")
        assert row["name"] not in {".", ".."}
        assert type(row["signing_required"]) is bool
    return rows


def staged_manifest_rows():
    return [
        row for row in manifest()
        if row["target"] == WINDOWS and row["channel"] == "stable"
        and row["kind"] in {"installer", "sbom"}
    ]


def test_seed_manifest_has_two_installers_and_two_inventories():
    rows = staged_manifest_rows()
    version = json.loads(APP_PACKAGE.read_text(encoding="utf-8"))["version"]
    assert {row["name"].format(version=version) for row in rows if row["kind"] == "installer"} == {
        f"Aletheia_{version}_x64_en-US.msi", f"Aletheia_{version}_x64-setup.exe"
    }
    assert {row["name"] for row in rows if row["kind"] == "sbom"} == {
        "native.cdx.json", "frontend.cdx.json"
    }
    assert all(row["signing_required"] == (row["kind"] == "installer") for row in rows)


def test_manifest_names_match_current_staging_entry_point(tmp_path):
    rows = staged_manifest_rows()
    version = json.loads(APP_PACKAGE.read_text(encoding="utf-8"))["version"]
    bundle = tmp_path / "bundle"
    names = set()
    inputs = {}
    for row in rows:
        name = row["name"].format(version=version)
        assert name not in names
        names.add(name)
        if row["kind"] == "installer":
            directory = bundle / ("msi" if name.endswith(".msi") else "nsis")
            directory.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(b"installer fixture")
        else:
            path = tmp_path / name
            path.write_text(json.dumps({
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {
                    "component": {"name": "aletheia-app", "version": version, "bom-ref": "root"}
                },
                "components": [],
                "dependencies": [{"ref": "root", "dependsOn": []}],
            }), encoding="utf-8")
            inputs[name] = path
    output = tmp_path / "staged"
    stage(bundle, inputs["native.cdx.json"], inputs["frontend.cdx.json"], output)
    assert {asset.name for asset in output.iterdir()} == names | {"SHA256SUMS.txt"}

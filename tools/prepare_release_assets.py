"""Stage the Windows installers and their dependency inventories for attestation."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from urllib.parse import quote

APP_PACKAGE = Path(__file__).resolve().parents[1] / "rust/aletheia-app/package.json"


def read_bom(path: Path, version: str) -> dict:
    bom = json.loads(path.read_text(encoding="utf-8-sig"))
    if bom.get("bomFormat") != "CycloneDX" or bom.get("specVersion") != "1.5":
        raise ValueError(f"{path.name} must be a CycloneDX 1.5 inventory")
    root = bom["metadata"]["component"]
    if (root.get("name"), root.get("version")) != ("aletheia-app", version):
        raise ValueError(f"{path.name} does not describe Aletheia {version}")
    return bom


def normalize_and_validate_references(bom: dict) -> None:
    components = [bom["metadata"]["component"], *bom["components"]]
    renamed = {}
    refs = set()
    for component in components:
        ref = component["bom-ref"]
        if ref.startswith("path+file://"):
            identity = f"{quote(component['name'], safe='')}@{quote(component['version'], safe='')}"
            portable = f"urn:aletheia:cargo:{identity}"
            renamed[ref] = portable
            component["bom-ref"] = portable
            component["purl"] = f"pkg:cargo/{identity}"
            ref = portable
        if not ref or ref in refs:
            raise ValueError(f"missing or duplicate SBOM component reference: {ref}")
        refs.add(ref)

    declared = set()
    for dependency in bom["dependencies"]:
        ref = renamed.get(dependency["ref"], dependency["ref"])
        if ref not in refs or ref in declared:
            raise ValueError(f"unknown or duplicate SBOM dependency source: {ref}")
        declared.add(ref)
        dependency["ref"] = ref
        if "dependsOn" in dependency:
            targets = [renamed.get(target, target) for target in dependency["dependsOn"]]
            if not set(targets) <= refs:
                raise ValueError(f"unknown SBOM dependency target for: {ref}")
            dependency["dependsOn"] = targets
    if bom["metadata"]["component"]["bom-ref"] not in declared:
        raise ValueError("missing SBOM dependency record for Aletheia")


def stage(bundle: Path, native: Path, frontend: Path, output: Path) -> None:
    version = json.loads(APP_PACKAGE.read_text(encoding="utf-8"))["version"]
    installers = (
        bundle / "msi" / f"Aletheia_{version}_x64_en-US.msi",
        bundle / "nsis" / f"Aletheia_{version}_x64-setup.exe",
    )
    for installer in installers:
        if not installer.is_file() or installer.stat().st_size == 0:
            raise ValueError(f"missing or empty installer: {installer}")
    inventories = {}
    for name, path in (("native.cdx.json", native), ("frontend.cdx.json", frontend)):
        bom = read_bom(path, version)
        normalize_and_validate_references(bom)
        inventories[name] = json.dumps(bom, ensure_ascii=False, indent=2) + "\n"

    output.mkdir(parents=True)
    for installer in installers:
        shutil.copyfile(installer, output / installer.name)
    for name, inventory in inventories.items():
        (output / name).write_text(inventory, encoding="utf-8", newline="\n")

    checksums = []
    for name in sorted([*(installer.name for installer in installers), *inventories]):
        with (output / name).open("rb") as artifact:
            checksums.append(f"{hashlib.file_digest(artifact, 'sha256').hexdigest()}  {name}\n")
    (output / "SHA256SUMS.txt").write_text("".join(checksums), encoding="ascii", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True, type=Path)
    parser.add_argument("--native-sbom", required=True, type=Path)
    parser.add_argument("--frontend-sbom", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        stage(args.bundle_dir, args.native_sbom, args.frontend_sbom, args.output)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        parser.exit(1, f"Release staging failed: {exc}\n")


if __name__ == "__main__":
    main()

"""Inspect one function with a saved project's annotations."""

import argparse
from pathlib import Path

from aletheia_native import Project, Snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("project", type=Path)
    parser.add_argument("--address", type=lambda value: int(value, 0))
    args = parser.parse_args()

    snapshot = Snapshot.open(args.sample)
    project = Project.open(args.project)
    project.bind(snapshot)
    names = {row["rva"]: row["name"] for row in project.to_dict()["function_names"]}
    address = args.address if args.address is not None else next(iter(names), 0)
    view = snapshot.disassemble(address)
    rva = view["base_rva"]
    va = snapshot.pe_info()["image_base"] + rva
    print(f"{names.get(rva, 'unnamed function')} at {va:#x}")
    print(f"{len(view['instructions'])} instructions, SHA-256 {snapshot.sha256}")


if __name__ == "__main__":
    main()

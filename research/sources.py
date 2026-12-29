# SPDX-License-Identifier: AGPL-3.0-or-later
"""Download explicitly requested, pinned reference tables only. Never supply an image."""
import argparse
from pathlib import Path

from common import sha, require
from stock_report import G3

XREF = '6c4a945db3b9360e7325c291bf3e0d9f543154c1'
DJI = '0ecda0cc8eb4c9e89f31f9c261d68db3a04f08ec'
ATLAS = {
    "insn_16.txt": ("fxsheep/seewa-eks", XREF, "info/t32_insn_bruteforce/insn_16.txt",
                    "a46a629b76648e42677fe0f643a5c65ab51613d61630680d3fc050bac050e8bf"),
    "insn_32_0x100.txt.xz": ("fxsheep/seewa-eks", XREF, "info/t32_insn_bruteforce/insn_32_0x100.txt.xz",
                            "243228c5a116b422d3188fbf9625d117b13b2fc9796b4825b9eea6f0f6085ea1"),
    "g3-v2.csv": ("LAP87/OpenDJI", DJI, "findings/dsp/data/g3-dsp-boundary-v2-unknown-runs.csv", G3)
}
ISA = "6016ce701bf4f62ebef1c84f0d319228b0af5495"
ISA_TABLES = {
    "ceva-x-core-regs.csv": "7975c9894e7f7c97a01cb78853bb286e1fa6ac23caaa3ae826f1a9d87d6e5a6a",
    "ceva-x-examples.csv": "f1645f1e71bc0982a939ae5b99f7c67cc1949b8c6515e3fb9a3cde593825e3a6",
    "ceva-x-fixed-encodings.csv": "935515bdceb9776eead7b679875cb20bb11516c34063734e6021074981768cd4",
    "ceva-x-forms.csv": "4b863a6f57f6c4ba8415c77d74dce26148638516e0c36d7da44b975ad8fd95e2",
    "ceva-x-instructions.csv": "aa96c495dad3a3be05f3c0776f9706a29a62f7c297ff6b3f8d34c0c44d52b5ab",
    "ceva-x-latencies.csv": "d6cf478bc48aef4b3d15f7eae20c423c6240bf351ed0dc55adb23ea4cab06df8",
    "ceva-x-vps0.csv": "2c868041faaaf991b3bba62c72eccecfbad659574f6174adda31c18a10c5f3d4",
}
G3_EXTRA = {
    "g3-dsp-unknown-runs.csv": "0ed86709b27f0b36d118ac39486f01fd6900434aedfb421d9006ffa7529c861d",
    "g3-dsp-b3c8-second-cell-model-v2.csv": "3f23fc740e53861fcdca14183df36f19c30cd75497ea010c615806f25fc87bd4",
    "g3-dsp-boundary-v2-extension-absorption.csv": "1dafb3e91788dd9764487403ac7d18cf7f345b5d74e4a4f425fe95bd669093d7",
}

def _opendji(revision, tables):
    return {name: ("LAP87/OpenDJI", revision, f"findings/dsp/data/{name}", digest)
            for name, digest in tables.items()}


def _read(folder, files, fetch):
    folder = Path(folder)
    if fetch:
        folder.mkdir(exist_ok=True, parents=True)
    for name, (repo, revision, source, expected) in files.items():
        path = folder / name
        if fetch and not path.exists():
            from urllib.request import urlopen
            url = f"https://raw.githubusercontent.com/{repo}/{revision}/{source}"
            with urlopen(url, timeout=40) as remote:
                data = remote.read()
            require(sha(data) == expected, f"downloaded table hash mismatch for {name}")
            with path.open("xb") as stream:
                stream.write(data)
        require(path.is_file(), f"missing {name}, see sources.py --help")
        data = path.read_bytes()
        if name in ISA_TABLES:
            data = data.replace(b"\r\n", b"\n")
        require(sha(data) == expected, f"changed table {name}")
    return [folder/name for name in files]


def isa_tables(folder, fetch=False):
    return _read(folder, _opendji(ISA, ISA_TABLES), fetch)


def crosswalk_tables(folder, fetch=False):
    crosswalk = {k: v for k, v in ISA_TABLES.items()
                 if k in ("ceva-x-fixed-encodings.csv", "ceva-x-forms.csv")}
    return _read(folder, _opendji(ISA, crosswalk), fetch)


def public_tables(folder, fetch=False):
    return crosswalk_tables(folder, fetch) + _read(folder, ATLAS, fetch)


def g3_tables(folder, fetch=False):
    return _read(folder, {"g3-v2.csv": ATLAS["g3-v2.csv"], **_opendji(DJI, G3_EXTRA)}, fetch)


if __name__ == "__main__":
    groups = {"isa": isa_tables, "atlas": public_tables, "g3": g3_tables}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path, help="External table directory")
    parser.add_argument("--group", choices=[*groups,"all"], default="atlas")
    parser.add_argument("--fetch", action="store_true", help="Fetch missing files from pinned revisions")
    args = parser.parse_args()
    targets = groups.values() if args.group == "all" else [groups[args.group]]
    paths = {p for group in targets for p in group(args.folder, args.fetch)}
    print(f"Verified {len(paths)} public tables")

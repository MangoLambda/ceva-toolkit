# SPDX-License-Identifier: AGPL-3.0-or-later
"""Load only the pinned source snapshots bundled with this distribution."""
from importlib import import_module
from pathlib import Path
import sys

PACKAGE = Path(__file__).resolve().parent
VENDOR = PACKAGE / "_vendor"
if not VENDOR.is_dir():
    VENDOR = PACKAGE.parent / "vendor"
DSP = VENDOR / "openofdm" / "dsp"


def _load():
    # The upstream modules use absolute imports. Avoid shadowing unrelated
    # packages after import, and refuse to reuse an unpinned prior import.
    previous = sys.path[:]
    try:
        sys.path[:0] = [str(DSP), str(VENDOR)]
        loaded = []
        for name in ("dsp_container", "ceva_asm", "ceva_sim", "ceva_trace", "cevax"):
            module = import_module(name)
            expected = VENDOR / "cevax" if name == "cevax" else DSP
            if Path(module.__file__).resolve().parent != expected.resolve():
                raise ImportError(f"Conflicting module {name} loaded from {module.__file__}")
            loaded.append(module)
        return loaded
    finally:
        sys.path[:] = previous


container, asm, sim, trace, cevax = _load()

import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

import split_pe  # noqa: E402


class TestMhfzSplitPe(unittest.TestCase):
    def test_config_valid(self) -> None:
        cfg = json.loads((ROOT / "config/mhfz/config.json").read_text(encoding="utf-8"))
        self.assertEqual(cfg["version"], "mhfz")
        self.assertEqual(cfg["arch"], "x86")

    def test_x86_coff_obj_emitter(self) -> None:
        obj = split_pe.build_x86_coff_obj(b"\x55\x8b\xec\x5d\xc3", "fn_10001000")
        mach, nsec = struct.unpack_from("<HH", obj, 0)
        self.assertEqual((mach, nsec), (0x014C, 1))
        self.assertIn(b"_fn_10001000\x00", obj)


if __name__ == "__main__":
    unittest.main()

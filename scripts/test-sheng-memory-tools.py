#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Small stdlib regressions for the sheng memory-inventory decoders."""
import importlib.util
import struct
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, HERE / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


FDT = load("sheng_fdt_inventory", "analyze-sheng-fdt.py")
ADT = load("sheng_memory_adt", "decode-sheng-memory-adt.py")


class FdtCellTests(unittest.TestCase):
    def test_address_default_is_two(self):
        props = []
        self.assertEqual(FDT.cells_for(props, "/memory", "/", "#address-cells"), 2)

    def test_size_default_is_one(self):
        props = []
        self.assertEqual(FDT.cells_for(props, "/memory", "/", "#size-cells"), 1)

    def test_explicit_parent_cells_are_used(self):
        props = [
            {"path": "/reserved-memory", "name": "#address-cells",
             "value": struct.pack(">I", 2)},
            {"path": "/reserved-memory", "name": "#size-cells",
             "value": struct.pack(">I", 2)},
        ]
        self.assertEqual(FDT.cells_for(props, "/reserved-memory/x",
                                       "/reserved-memory", "#size-cells"), 2)


class AdtRangeTests(unittest.TestCase):
    def test_little_endian_base_size_pairs(self):
        data = struct.pack("<QQQQ", 0x8B8700000, 0x7900000, 0xA00000000, 0x4000)
        decoded = ADT.decode_pairs(data)
        self.assertEqual(decoded["capacity_slots"], 2)
        self.assertEqual(decoded["nonzero_count"], 2)
        self.assertEqual(decoded["entries"][0]["base"], "0x8b8700000")
        self.assertEqual(decoded["entries"][0]["end_exclusive"], "0x8c0000000")
        self.assertEqual(decoded["entries"][1]["end_exclusive"], "0xa00004000")

    def test_zero_padding_slots_are_omitted(self):
        data = struct.pack("<QQ", 0x880000000, 0x4000) + bytes(16)
        decoded = ADT.decode_pairs(data)
        self.assertEqual(decoded["capacity_slots"], 2)
        self.assertEqual(decoded["nonzero_count"], 1)

    def test_partial_pair_is_rejected(self):
        with self.assertRaises(ValueError):
            ADT.decode_pairs(bytes(15))


if __name__ == "__main__":
    unittest.main(verbosity=2)

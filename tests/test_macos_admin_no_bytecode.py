#!/usr/bin/env python3
"""回归：macOS 提权检查/恢复 U 盘禁止写 __pycache__ 进 App 包（避免破坏签名封条和 TCC 授权）。"""
import os
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SWIFT = os.path.join(ROOT, "mac", "app", "RootSSH", "main.swift")


def _src():
    with open(SWIFT, encoding="utf-8") as f:
        return f.read()


def _func_block(src, start_marker, end_marker):
    s = src.index(start_marker)
    return src[s:src.index(end_marker, s)]


class TestMacOsAdminNoBytecode(unittest.TestCase):
    def test_inspect_disk_no_bytecode_and_cancel(self):
        block = _func_block(_src(), "func inspectDisk()", "func restoreDisk()")
        self.assertIn("with administrator privileges", block)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", block)
        self.assertIn("-B", block)
        self.assertIn('o.contains("-128")', block)

    def test_restore_disk_no_bytecode_and_cancel(self):
        block = _func_block(_src(), "func restoreDisk()", "// MARK: 300.12")
        self.assertIn("with administrator privileges", block)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", block)
        self.assertIn("-B", block)
        self.assertIn('o.contains("-128")', block)

    def test_inspect_lvm_no_bytecode_and_cancel(self):
        block = _func_block(_src(), "func inspectLVM()", "// MARK: Root SSH")
        self.assertIn("with administrator privileges", block)
        self.assertIn("PYTHONDONTWRITEBYTECODE=1", block)
        self.assertIn("-B", block)
        self.assertIn("PYTHONPATH=", block)
        self.assertIn('o.contains("-128")', block)


if __name__ == "__main__":
    unittest.main()

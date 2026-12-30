# SPDX-License-Identifier: MIT
"""Run with python -B cmake/test_import_apkid_rules.py [APKiD checkout ...]."""
import pathlib
import shutil
import sys
import tempfile
import unittest

from import_apkid_rules import load_rules


class ImportRules(unittest.TestCase):
    def check_checkout(self, checkout):
        source = checkout / "apkid" / "rules"
        files = load_rules(checkout)
        self.assertEqual(files["LICENSE"], (checkout / "LICENSE.GPL").read_bytes())
        self.assertEqual(len(files) - 1, len(list(source.rglob("*.yara"))))
        abnormal = files["dex/abnormal.yara"]
        self.assertIn(b"dex.header.link_off != 0x0", abnormal)
        self.assertIn(b"dex.header.file_size < uint32(0x34)", abnormal)
        compilers = files["dex/compilers.yara"]
        modern = b"dex.header.link_off != 0x0" in (source / "dex/abnormal.yara").read_bytes()
        self.assertEqual(compilers.count(b"dex.map_list.items["), 93 if modern else 74)
        self.assertEqual(b"uint32(0x64) + 32 * i + 12" in compilers, modern)
        self.assertIn(b"cxapkid_dex_unicode_field_names >= 3", files["dex/obfuscators.yara"])
        self.assertIn(b"cxapkid_dex_unicode_method_names >= 3", files["dex/obfuscators.yara"])

        with tempfile.TemporaryDirectory() as tmp:
            copy = pathlib.Path(tmp)
            shutil.copyfile(checkout / "LICENSE.GPL", copy / "LICENSE.GPL")
            shutil.copytree(source, copy / "apkid/rules")
            path = copy / "apkid/rules/dex/abnormal.yara"
            original = path.read_bytes().replace(b"\r\n", b"\n")
            path.write_bytes(original.replace(b"\n", b"\r\n"))
            self.assertEqual(load_rules(copy), files)
            link = b"link_off " if modern else b"link_offset "
            other = b"link_offset " if modern else b"link_off "
            for bad in (original.replace(link, b"unknown "), original + original,
                        original.replace(link, other)):
                path.write_bytes(bad)
                with self.assertRaisesRegex(ValueError, "dex/abnormal.yara"):
                    load_rules(copy)

    def test_import(self):
        for checkout in checkouts:
            with self.subTest(checkout=checkout):
                self.check_checkout(checkout)


checkouts = [pathlib.Path(__file__).resolve().parents[1] / "dep/APKiD"]
if __name__ == "__main__":
    if sys.argv[1:]:
        checkouts = list(map(pathlib.Path, sys.argv[1:]))
    unittest.main(argv=sys.argv[:1])

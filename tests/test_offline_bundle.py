import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from deploy.install_offline import verify, target
from tools.build_offline import lock_wheels

class OfflineBundle(unittest.TestCase):
    def make(self,p):
        f=p/"example.txt";f.write_text("test",encoding="utf-8")
        m={"format":1,"product":"NEXORA","version":"0.2.0","profile":"core",
           "target":target(),"files":{"example.txt":hashlib.sha256(f.read_bytes()).hexdigest()}}
        (p/"bundle-manifest.json").write_text(json.dumps(m),encoding="utf-8")
        return m
    def test_verify_and_detect_changes(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);self.make(p)
            self.assertEqual(verify(p)["profile"],"core")
            (p/"example.txt").write_text("modified",encoding="utf-8")
            with self.assertRaises(ValueError): verify(p)
    def test_unexpected_and_missing_file(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);self.make(p)
            (p/"extra.py").write_text("x",encoding="utf-8")
            with self.assertRaises(ValueError): verify(p)
            (p/"extra.py").unlink();(p/"example.txt").unlink()
            with self.assertRaises(ValueError): verify(p)
    def test_target_mismatch(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);m=self.make(p);m["target"]["python"]="0.0"
            (p/"bundle-manifest.json").write_text(json.dumps(m),encoding="utf-8")
            with self.assertRaises(ValueError): verify(p)
    def test_lock(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);(p/"sample_name-1.2.3-py3-none-any.whl").write_bytes(b"wheel")
            self.assertTrue(lock_wheels(p).startswith("sample-name==1.2.3 --hash=sha256:"))
            (p/"sample_name-2.0.0-py3-none-any.whl").write_bytes(b"other")
            with self.assertRaises(ValueError): lock_wheels(p)

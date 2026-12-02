import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

spec = importlib.util.spec_from_file_location('reddit_analysis', Path(__file__).parents[1] / 'scripts/reddit_analysis.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ArchiveInspection(unittest.TestCase):
    @patch.object(module.subprocess, "run")
    def test_xapk_preserves_identity_and_private_plan(self, resource_run):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            pack, out, ext = [root / name for name in ('packages', 'results', 'extracted')]
            for p in (pack, out, ext):
                p.mkdir()
            apk = io.BytesIO()
            with zipfile.ZipFile(apk, 'w') as z:
                z.writestr('classes.dex', b'\x00client_id\x00https://example.invalid/oauth\x00')
            with zipfile.ZipFile(pack / 'fixture.xapk', 'w') as z:
                z.writestr('../../base.apk', apk.getvalue())
                z.writestr('manifest.json', '{"package_name":"example.fixture"}')
            plan = [{'tool': 'inspect-android-method', 'args': ['example.Config', 'getClient', '--detail', 'complete']}]
            (pack / 'investigation.json').write_text(json.dumps(plan))
            calls = []
            module.analyze(pack, out, ext, lambda label, args: calls.append((label, args)))
            self.assertFalse((root / 'base.apk').exists())
            self.assertEqual(calls[-1][0], 'reddit-followup-000')
            self.assertEqual(calls[-1][1][2], 'example.Config')
            inventory = json.loads((out / 'reddit-apk-inventory.json').read_text())
            self.assertEqual(inventory[0]['member'], '../../base.apk')
            strings = json.loads((out / 'reddit-auth-strings.json').read_text())
            self.assertEqual(strings[0]['hits'][0]['offset'], 1)
            self.assertEqual(strings[0]['matched_strings'], 2)
            (pack / 'investigation.json').write_text(json.dumps([{'tool': 'run-command', 'args': []}]))
            with self.assertRaisesRegex(ValueError, 'Unsupported investigation'):
                module.analyze(pack, out, ext, lambda *args: None)


if __name__ == '__main__':
    unittest.main()

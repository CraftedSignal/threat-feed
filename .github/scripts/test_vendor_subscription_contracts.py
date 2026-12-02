import importlib.util
import json
import subprocess
import sys
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent

def load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader
    spec.loader.exec_module(module)
    return module

payload = load("payload", HERE / "build-dispatch-payload.py")
link_contract = load("taxonomy_links", HERE / "check_taxonomy_links.py")


class VendorSubscriptionContracts(unittest.TestCase):
    def test_dispatch_emits_poc_flag(self):
        with tempfile.TemporaryDirectory() as directory:
            brief = Path(directory) / "brief.md"
            brief.write_text('---\nslug: test-brief\ntitle: Test\nhas_poc: true\n---\n', encoding="utf-8")
            self.assertTrue(payload.parse(str(brief))["has_poc"])
            brief.write_text('---\nslug: test-brief\ntitle: Test\n---\n', encoding="utf-8")
            self.assertFalse(payload.parse(str(brief))["has_poc"])

    def test_dispatch_reads_frontmatter_up_to_its_closing_line(self):
        # "---" inside the front matter or the body must not end it early:
        # 63 published briefs contain the sequence (mostly Atomic Red Team
        # anchors), and one lost tags, vendors and products from its
        # new-brief notification.
        with tempfile.TemporaryDirectory() as directory:
            brief = Path(directory) / "brief.md"
            brief.write_text(
                "---\n"
                "slug: test-brief\n"
                "title: 'Atomic test 3 --- esentutl copy'\n"
                "description: See https://example.test/atomics#atomic-test-3---esentutl\n"
                "type: threat\n"
                "severities: [high]\n"
                "vendors: [Acme]\n"
                "products: [WidgetServer]\n"
                "tags: [credential-access]\n"
                "---\n"
                "\nBody with another --- separator.\n",
                encoding="utf-8",
            )
            parsed = payload.parse(str(brief))
            self.assertEqual(parsed["type"], "threat")
            self.assertEqual(parsed["severity"], "high")
            self.assertEqual(parsed["vendors"], ["Acme"])
            self.assertEqual(parsed["products"], ["WidgetServer"])
            self.assertEqual(parsed["tags"], ["credential-access"])
            self.assertEqual(parsed["title"], "Atomic test 3 --- esentutl copy")
            brief.write_text("---\nslug: no-close\n", encoding="utf-8")
            self.assertIsNone(payload.parse(str(brief)))
            brief.write_text("---\nslug: closing-at-eof\ntype: advisory\n---", encoding="utf-8")
            self.assertEqual(payload.parse(str(brief))["type"], "advisory")

    def test_contract_rejects_dead_taxonomy_but_ignores_external_products_url(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            page = root / "briefs" / "story" / "index.html"
            page.parent.mkdir(parents=True)
            page.write_text('<a href="/vendors/missing/">Missing</a><a href="https://example.test/products/a">Source</a>', encoding="utf-8")
            self.assertTrue(any("/vendors/missing/" in error for error in link_contract.check(root)))
            target = root / "vendors" / "missing" / "index.html"
            target.parent.mkdir(parents=True)
            target.write_text("ok", encoding="utf-8")
            self.assertFalse(link_contract.check(root))

    def test_taxonomy_parallel_checks_match_serial_results(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for i in range(130):
                page = root / "briefs" / str(i) / "index.html"
                page.parent.mkdir(parents=True)
                page.write_text(
                    '<a href="/vendors/known/">Known</a>'
                    '<a href="/products/missing%20product/">Missing</a>'
                    '<a href="/subscribe/?vendor=Acme&amp;source=feed">Subscribe</a>'
                    '<a href="https://example.test/products/other">External</a>', encoding="utf-8"
                )
            target = root / "vendors" / "known" / "index.html"
            target.parent.mkdir(parents=True)
            target.write_text("ok", encoding="utf-8")
            script = str(HERE / "check_taxonomy_links.py")
            serial = subprocess.run([sys.executable, script, str(root), "--workers", "1"], capture_output=True)
            parallel = subprocess.run([sys.executable, script, str(root), "--workers", "2"], capture_output=True)
            self.assertEqual(serial.returncode, 1)
            self.assertEqual((serial.returncode, serial.stdout, serial.stderr),
                             (parallel.returncode, parallel.stdout, parallel.stderr))
            self.assertEqual(serial.stderr.count(b"taxonomy link has no generated target"), 130)
            self.assertEqual(serial.stderr.count(b"vendor subscription link target is missing"), 130)
            invalid = subprocess.run([sys.executable, script, str(root), "--workers", "0"], capture_output=True)
            self.assertNotEqual(invalid.returncode, 0)
            self.assertIn(b"workers must be positive", invalid.stderr)


if __name__ == "__main__":
    unittest.main()

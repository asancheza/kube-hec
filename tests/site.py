"""Validate static site links and the actual recorded benchmark values."""

from html.parser import HTMLParser
from pathlib import Path
import json
import statistics
import unittest
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "docs"


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids = []
        self.links = []
        self.assets = []
        self.rows = {}
        self.table_cells = []
        self.in_cell = False
        self.cell_text = ""

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "a":
            self.links.append(attrs["href"])
        if tag in ("script", "img") or tag == "link" and attrs.get("rel") in ("stylesheet", "icon"):
            self.assets.append(attrs.get("src", attrs.get("href")))
        if "data-agent" in attrs:
            self.rows[attrs["data-agent"]] = attrs
        if tag == "td":
            self.in_cell = True
            self.cell_text = ""

    def handle_data(self, text):
        if self.in_cell:
            self.cell_text += text

    def handle_endtag(self, tag):
        if tag == "td":
            self.table_cells.append(self.cell_text.strip())
            self.in_cell = False


class StaticSite(unittest.TestCase):
    def setUp(self):
        self.page = Page()
        self.page.feed((SITE / "index.html").read_text())

    def test_local_assets_and_fragment_targets_exist(self):
        self.assertEqual(len(self.page.ids), len(set(self.page.ids)))
        for target in self.page.assets:
            with self.subTest(asset=target):
                url = urlsplit(target)
                self.assertFalse(url.scheme or url.netloc)
                self.assertTrue((SITE / url.path).is_file())
        for target in self.page.links:
            url = urlsplit(target)
            if not url.scheme and not url.netloc:
                with self.subTest(link=target):
                    if url.path:
                        self.assertTrue((SITE / url.path).is_file())
                    elif url.fragment:
                        self.assertIn(url.fragment, self.page.ids)
        self.assertTrue((SITE / ".nojekyll").is_file())

    def test_chart_and_table_match_recorded_medians(self):
        recorded = json.loads((ROOT / "bench/vector-tuned-full-tls-macos.json").read_text())
        expected_cells = []
        for label, engine in [("kube-hec", "kube-hec"), ("Vector", "vector"), ("Fluent Bit", "fluent-bit")]:
            rows = [row for row in recorded["results"] if row["engine"] == engine]
            self.assertEqual(len(rows), 3)
            for attribute, key, digits in [
                ("cpu", "cpu_seconds", 4), ("rss", "peak_rss_mib", 2), ("time", "delivery_seconds", 4),
            ]:
                value = statistics.median(row[key] for row in rows)
                with self.subTest(agent=label, metric=key):
                    self.assertEqual(float(self.page.rows[label]["data-" + attribute]), value)
                expected_cells.append(f"{value:.{digits}f}")
        self.assertEqual(self.page.table_cells, expected_cells)
        self.assertTrue(recorded["tls"] and recorded["sample_payload_parity"])
        self.assertEqual(recorded["vector_processing_threads"], 2)
        self.assertTrue(all(row["events"] == 50000 for row in recorded["results"]))


if __name__ == "__main__":
    unittest.main()

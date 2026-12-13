"""1.11.1, день 10: gist в sources.txt и в пункте меню «Свои списки»."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import subprocess
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r10", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
GIST_ID = "07cee7ac810c9d222fbebddff8c1d1b8"
GIST = f"gist:sngvy/{GIST_ID}/blacklist.txt"


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name]
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


class UpdaterGist(unittest.TestCase):
    def test_gist_is_downloaded_from_gist_host(self):
        out = run_updater("r10_gist", TEST_SOURCES=GIST, SCEN_LIST_CONTENT="198.51.100.0/24")
        self.assertIn("своих 1", out)
        self.assertNotIn("некорректная запись", out)
        urls = (ROOT / "t" / "r10_gist" / "list_urls").read_text().split()
        self.assertIn(f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/blacklist.txt", urls)
        self.assertFalse([u for u in urls if "jsdelivr" in u and "gist" in u])
        cache = list((ROOT / "t" / "r10_gist" / "fw" / "scanner-cache").glob("custom_*_blacklist.txt"))
        self.assertEqual(len(cache), 1)

    def test_bad_gist_records_are_refused(self):
        for index, spec in enumerate((f"gist:sngvy/{GIST_ID}/../x", f"gist:sngvy/zz/blacklist.txt",
                                      f"gist:sngvy/{GIST_ID}/", f"gist:sn_gvy/{GIST_ID}/a.txt",
                                      f"gist:{GIST_ID}/a.txt")):
            out = run_updater(f"r10_bad{index}", TEST_SOURCES=spec)
            self.assertIn("некорректная запись в sources.txt", out, spec)


class MenuGist(unittest.TestCase):
    def test_parse_forms(self):
        menu = load_menu()
        want = GIST
        for value in (GIST,
                      f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/blacklist.txt",
                      f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/{'a' * 40}/blacklist.txt",
                      f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/blacklist.txt?x=1#y"):
            self.assertEqual(menu.parse_source(value), want, value)

    def test_parse_rejects_page_and_junk(self):
        menu = load_menu()
        for value in (f"https://gist.github.com/sngvy/{GIST_ID}", "gist:sngvy/zz/a.txt",
                      f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/../a.txt",
                      f"https://evil.example/sngvy/{GIST_ID}/raw/a.txt"):
            with self.assertRaises(ValueError, msg=value):
                menu.parse_source(value)

    def test_repo_forms_still_work(self):
        menu = load_menu()
        self.assertEqual(menu.parse_source("https://raw.githubusercontent.com/o/r/main/a/b.txt"), "o/r@main/a/b.txt")

    def test_fetch_uses_only_the_gist_host(self):
        menu = load_menu()
        seen = []

        def fake(cmd, **kwargs):
            seen.append(cmd[-1])
            return subprocess.CompletedProcess(cmd, 0, stdout=b"198.51.100.0/24\n", stderr=b"")
        with mock.patch.object(menu.subprocess, "run", fake):
            self.assertEqual(menu.fetch_source(GIST), "198.51.100.0/24\n")
        self.assertEqual(seen, [f"https://gist.githubusercontent.com/sngvy/{GIST_ID}/raw/blacklist.txt"])


if __name__ == "__main__":
    unittest.main()

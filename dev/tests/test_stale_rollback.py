"""Находка 1: старые каталоги .rollback-* не должны ломать новое применение правил."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_stale", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
TOKEN_A = "a" * 32
TOKEN_B = "b" * 32


class StaleRollback(unittest.TestCase):
    def setUp(self):
        self.menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(self.menu)
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.menu.DIRECTORY = self.dir
        self.rolled = []

        def fake_rollback(token, locked=False):
            self.rolled.append((token, locked))
            import shutil
            shutil.rmtree(self.dir / (".rollback-" + token))

        self.menu.rollback_rules = fake_rollback

    def tearDown(self):
        self.tmp.cleanup()

    def clear(self):
        with contextlib.redirect_stdout(io.StringIO()):
            return self.menu.clear_stale_rollbacks()

    def test_no_stale_dirs_is_fine(self):
        self.assertTrue(self.clear())
        self.assertEqual(self.rolled, [])

    def test_stale_dir_is_rolled_back_under_the_held_lock(self):
        (self.dir / (".rollback-" + TOKEN_A)).mkdir()
        self.assertTrue(self.clear())
        self.assertEqual(self.rolled, [(TOKEN_A, True)])
        self.assertFalse((self.dir / (".rollback-" + TOKEN_A)).exists())

    def test_newest_is_rolled_back_first_and_oldest_last(self):
        old = self.dir / (".rollback-" + TOKEN_A)
        new = self.dir / (".rollback-" + TOKEN_B)
        old.mkdir()
        new.mkdir()
        os.utime(old, (1000, 1000))
        os.utime(new, (2000, 2000))
        self.assertTrue(self.clear())
        self.assertEqual([token for token, _ in self.rolled], [TOKEN_B, TOKEN_A])

    def test_foreign_names_are_left_alone(self):
        (self.dir / ".rollback-not-a-token").mkdir()
        self.assertTrue(self.clear())
        self.assertEqual(self.rolled, [])

    def test_failed_rollback_blocks_the_new_apply(self):
        (self.dir / (".rollback-" + TOKEN_A)).mkdir()

        def broken(token, locked=False):
            raise OSError("nft не отвечает")

        self.menu.rollback_rules = broken
        self.assertFalse(self.clear())

    def test_dir_that_survives_rollback_blocks_the_new_apply(self):
        (self.dir / (".rollback-" + TOKEN_A)).mkdir()
        self.menu.rollback_rules = lambda token, locked=False: None
        self.assertFalse(self.clear())

    def test_apply_rules_clears_stale_dirs_before_it_makes_its_own(self):
        source = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        body = source[source.index("def apply_rules"):source.index("def remove_rules")]
        clear = body.index("clear_stale_rollbacks()")
        mkdir = body.index("staging.mkdir(")
        self.assertLess(clear, mkdir)
        # Не вышло разобрать старое: замок отпускается и применение не начинается.
        self.assertRegex(body, re.compile(r"if not clear_stale_rollbacks\(\):\n(?:[^\n]*\n){1,3}?\s+return\n"))


if __name__ == "__main__":
    unittest.main()

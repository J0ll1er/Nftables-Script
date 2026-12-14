"""1.11.1, день 11: находки прогона агента (extra.txt и биты хоста, порядок проверок trusted/LAN_ALLOW, юникодные пробелы в переменных,
gist с именем «.» или ревизией, лишние аргументы, откат со своими gist-записями, диапазоны в профиле, кэш версии)."""
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r11", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
UPDATER = ROOT / "build" / "update-fw.sh"
ID = "07cee7ac810c9d222fbebddff8c1d1b8"
NBSP = " "


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=False, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def rules_of(name):
    return (ROOT / "t" / name / "fw" / "fw.nft").read_text(encoding="utf-8")


def set_elements(rules, name):
    match = re.search(r"set " + name + r" \{[^}]*?elements = \{ ([^}]*) \}", rules, re.S)
    return sorted(match.group(1).replace(" ", "").split(",")) if match else []


class ExtraTxt(unittest.TestCase):
    """№2: запись из extra.txt с битами хоста или неразрывным пробелом попадает в набор нормализованной, а не рушит обновление."""

    def test_host_bits_are_normalised(self):
        out = run_updater("r11_extra1", TEST_EXTRA="203.0.113.7/24")
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)
        self.assertIn("203.0.113.0/24", set_elements(rules_of("r11_extra1"), "sc4"))

    def test_nbsp_inside_a_record(self):
        out = run_updater("r11_extra2", TEST_EXTRA=f"203.0.113.0{NBSP}/24")
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)
        self.assertIn("203.0.113.0/24", set_elements(rules_of("r11_extra2"), "sc4"))

    def test_wide_network_still_names_the_file(self):
        out = run_updater("r11_extra3", dry=True, TEST_EXTRA="0.0.0.0/0")
        self.assertIn("extra.txt: запись 1 «0.0.0.0/0» закрыла бы весь интернет", out)
        self.assertIn("код возврата: 0", out)


class OrderOfChecks(unittest.TestCase):
    """№3: ошибка в LAN_ALLOW или trusted называет тот файл и ту запись, где она, а не общую проверку пересечений."""

    def test_lan_allow_is_named(self):
        out = run_updater("r11_lan1", dry=True, TEST_LAN="192.168.000.0/16")
        self.assertIn("LAN_ALLOW: «192.168.000.0/16» (запись 1)", out)
        self.assertNotIn("в trusted.txt или trusted.local.txt строка", out)

    def test_trusted_has_a_record_number(self):
        out = run_updater("r11_lan2", dry=True, TEST_TRUSTED="203.000.113.7")
        self.assertIn("trusted.txt и trusted.local.txt: «203.000.113.7» (запись", out)

    def test_host_bits_and_bom_are_accepted_in_lan_and_trusted(self):
        out = run_updater("r11_lan3", TEST_LAN="192.168.1.5/16 ﻿10.0.0.0/8", TEST_TRUSTED="203.0.113.7/24")
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)
        rules = rules_of("r11_lan3")
        self.assertEqual(set_elements(rules, "lan4"), ["10.0.0.0/8", "192.168.0.0/16"])
        self.assertIn("203.0.113.0/24", set_elements(rules, "tr4"))


class UnicodeSpaces(unittest.TestCase):
    """№4: неразрывный пробел разделяет записи в LAN_ALLOW, API_ALLOW и GEO_PORTS, как обычный."""

    def test_lan_allow(self):
        run_updater("r11_sp1", TEST_LAN=f"192.168.0.0/16{NBSP}10.0.0.0/8")
        self.assertEqual(set_elements(rules_of("r11_sp1"), "lan4"), ["10.0.0.0/8", "192.168.0.0/16"])

    def test_api_allow(self):
        run_updater("r11_sp2", TEST_CONF_APPEND=f'API_PORTS="2222"\nAPI_ALLOW="144.31.138.29{NBSP}203.0.113.9"')
        self.assertEqual(set_elements(rules_of("r11_sp2"), "ap4"), ["144.31.138.29", "203.0.113.9"])

    def test_geo_ports(self):
        run_updater("r11_sp3", TEST_CONF_APPEND=f'GEO_PORTS="443{NBSP}8443"')
        self.assertIn("th dport { 443,8443 }", rules_of("r11_sp3"))

    def test_zero_width_space_is_still_refused(self):
        out = run_updater("r11_sp4", dry=True, TEST_CONF_APPEND='GEO_PORTS="443​8443"')
        self.assertIn("ОШИБКА", out)


class UpdaterArguments(unittest.TestCase):
    """№8: лишние и пустые аргументы update-fw.sh дают код 2, ничего не применяя."""

    def run_script(self, *args):
        return subprocess.run(["bash", str(UPDATER), *args], text=True, capture_output=True, timeout=60)

    def test_extra_arguments(self):
        for args in (("--dry", "x"), ("", "--dry"), ("--blocklist", "--dry"), ("--dry", "--dry"), ("",)):
            result = self.run_script(*args)
            self.assertEqual(result.returncode, 2, args)
            self.assertIn("Неизвестный аргумент", result.stderr)


class GistNames(unittest.TestCase):
    """№5, №6, №7: имя файла gist не бывает «.» или хэшем ревизии; ошибка загрузки не говорит про зеркала."""

    def test_updater_refuses_dot(self):
        out = run_updater("r11_gist1", dry=True, TEST_SOURCES=f"gist:sngvy/{ID}/.")
        self.assertIn("некорректная запись в sources.txt", out)

    def test_menu_refuses_dot_and_revision_only(self):
        menu = load_menu()
        for value in (f"https://gist.githubusercontent.com/sngvy/{ID}/raw/.", f"gist:sngvy/{ID}/.",
                      f"https://gist.githubusercontent.com/sngvy/{ID}/raw/" + "a" * 40):
            with self.assertRaises(ValueError, msg=value):
                menu.parse_source(value)

    def test_menu_still_accepts_normal_names(self):
        menu = load_menu()
        for name in ("blacklist.txt", ".gitignore", "a" * 39):
            self.assertEqual(menu.parse_source(f"gist:sngvy/{ID}/{name}"), f"gist:sngvy/{ID}/{name}")

    def test_gist_failure_text(self):
        menu = load_menu()
        failed = subprocess.CompletedProcess([], 22, stdout=b"", stderr=b"")
        with mock.patch.object(menu.subprocess, "run", return_value=failed):
            with self.assertRaises(ValueError) as caught:
                menu.fetch_source(f"gist:sngvy/{ID}/blacklist.txt")
        self.assertIn("gist.githubusercontent.com", str(caught.exception))
        self.assertNotIn("jsDelivr", str(caught.exception))


class OldNumericGistIds(unittest.TestCase):
    """Старые gist имеют короткий числовой id: он принимается и в обновлялке, и в меню."""

    def test_updater(self):
        out = run_updater("r11_oldid", dry=True, TEST_SOURCES="gist:sngvy/1234567/blacklist.txt")
        self.assertNotIn("некорректная запись", out)

    def test_menu(self):
        menu = load_menu()
        self.assertEqual(menu.parse_source("https://gist.githubusercontent.com/sngvy/1234567/raw/a.txt"), "gist:sngvy/1234567/a.txt")
        with self.assertRaises(ValueError):
            menu.parse_source("gist:sngvy/zz/a.txt")


class MenuArguments(unittest.TestCase):
    """№9: неизвестный аргумент даёт код 2 и не от root."""

    def main_as(self, uid, *args):
        menu = load_menu()
        with mock.patch.object(menu.os, "geteuid", return_value=uid), mock.patch.object(menu.sys, "argv", ["fw-menu", *args]):
            with self.assertRaises(SystemExit) as caught:
                menu.main()
        return caught.exception.code

    def test_unknown_argument_not_root(self):
        self.assertEqual(self.main_as(1000, "--foo"), 2)
        self.assertEqual(self.main_as(1000, "--rollback", "zz"), 2)
        self.assertEqual(self.main_as(1000, "--check"), 2)

    def test_plain_launch_not_root_still_asks_for_root(self):
        self.assertEqual(self.main_as(1000), "Запусти fw-menu от root.")
        self.assertEqual(self.main_as(1000, "--profile"), "Запусти fw-menu от root.")


class ProfileRanges(unittest.TestCase):
    """№10: порты подряд в геофильтре, которые никто не слушает, сворачиваются в диапазон."""

    def test_range_is_one_line(self):
        menu = load_menu()
        result = {"suggested": set(), "entries": [], "listening": {443}, "published": [], "profile": "x", "ufw": False}
        findings = menu.profile_findings(result, {443, *range(10000, 60001)}, set())
        idle = [line for line in findings if "никто не слушает" in line or "никто" in line or "не слушает" in line]
        self.assertEqual(len(idle), 1, findings[:3])
        self.assertIn("10000–60000 (50001 шт.)", idle[0])

    def test_single_ports_keep_their_text(self):
        menu = load_menu()
        result = {"suggested": set(), "entries": [], "listening": set(), "published": [], "profile": "x", "ufw": False}
        findings = menu.profile_findings(result, {443, 8443, 8444}, set())
        self.assertIn("Порт 443 есть в геофильтре, но его никто не слушает.", findings)
        self.assertIn("Порты 8443–8444 (2 шт.) есть в геофильтре, но их никто не слушает.", findings)


class RollbackWithGist(unittest.TestCase):
    """№1: откат на версию, которая не понимает gist:, не выполняется, пока такие записи лежат в sources.txt."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.menu = load_menu()
        self.menu.SOURCES = self.tmp / "sources.txt"
        self.menu.BACKUP_ROOT = self.tmp / "backups"

    def make_backup(self, knows_gist):
        backup = self.menu.BACKUP_ROOT / "upgrade.test"
        backup.mkdir(parents=True)
        (backup / "update-fw.sh").write_text("GIST_SPEC='^gist:[A-Za-z0-9-]+/[0-9a-f]{4,40}/[A-Za-z0-9._-]+$'\n" if knows_gist else "SOURCE_SPEC=x\n")
        (backup / "fw-menu").write_text('FW_VERSION = "1.11.0"\n')

    def test_local_rollback_is_refused(self):
        self.make_backup(False)
        self.menu.SOURCES.write_text(f"gist:sngvy/{ID}/blacklist.txt\n")
        output = io.StringIO()
        with redirect_stdout(output), mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", side_effect=AssertionError("вопрос про откат не должен задаваться")), \
                mock.patch.object(self.menu, "restore_file") as restore:
            self.menu.rollback_local()
        self.assertIn(f"gist:sngvy/{ID}/blacklist.txt", output.getvalue())
        restore.assert_not_called()

    def test_local_rollback_without_gist_entries_goes_on(self):
        self.make_backup(False)
        output = io.StringIO()
        with redirect_stdout(output), mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", return_value="нет") as ask:
            self.menu.rollback_local()
        ask.assert_called_once()

    def test_local_rollback_to_a_copy_that_knows_gist_goes_on(self):
        self.make_backup(True)
        self.menu.SOURCES.write_text(f"gist:sngvy/{ID}/blacklist.txt\n")
        with redirect_stdout(io.StringIO()), mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", return_value="нет") as ask:
            self.menu.rollback_local()
        ask.assert_called_once()

    def test_remote_rollback_is_refused(self):
        self.menu.SOURCES.write_text(f"gist:sngvy/{ID}/blacklist.txt\n")
        releases = [{"version": "1.10.0", "items": ["что-то"]}]
        output = io.StringIO()
        with redirect_stdout(output), mock.patch.object(self.menu, "load_releases", return_value=releases), \
                mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", side_effect=AssertionError("вопрос не должен задаваться")), \
                mock.patch.object(self.menu, "install_version") as install:
            self.menu.rollback_remote()
        install.assert_not_called()
        self.assertIn("gist:", output.getvalue())


class VersionCache(unittest.TestCase):
    """Кэш версии, который нельзя записать, не даёт трассировку."""

    def test_unwritable_cache_is_quiet(self):
        menu = load_menu()
        menu.MOTD_CACHE = Path("/nonexistent-dir-r11/latest-version.json")
        with mock.patch.object(menu, "fetch_ref", side_effect=OSError("нет сети")):
            menu.refresh_latest_version()


if __name__ == "__main__":
    unittest.main()

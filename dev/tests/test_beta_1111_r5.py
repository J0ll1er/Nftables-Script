"""1.11.1, день 5: находки прогона агента (установщик с -I, SSH-порт в API_PORTS, геобаза и ASN по размеру,
глубокий JSON, итоговая строка без управляющих символов, точные таймеры отката, три версии в списке отката)."""
import contextlib
import hashlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r5", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
DEEP = "[" * 100000 + "]" * 100000
API_CONF = 'API_PORTS="{ports}"\nAPI_ALLOW="198.51.100.9"'


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=True, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def sandbox(name):
    return ROOT / "t" / name / "fw"


class InstallerIsolation(unittest.TestCase):
    """А1: python3 в установщике и в запуске установщика из меню не берёт модули из текущего каталога."""

    def test_every_python3_call_in_the_installer_is_isolated(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        offenders = re.findall(r'python3 (?:-(?!I)|"\$stage)[^\n]*', text)
        self.assertEqual(offenders, [])

    def test_menu_runs_the_downloaded_installer_from_the_root_directory(self):
        menu = load_menu()
        installer = "bash <<'INSTALL_FW'\nFW_VERSION='9.9.9'\nINSTALL_FW\n"
        menu.fetch_ref = lambda ref, name: installer
        menu.published_hash = lambda version: (hashlib.sha256(installer.encode("utf-8")).hexdigest(), "")
        calls = []

        def fake_run(command, *args, **kwargs):
            calls.append((list(command), kwargs))
            return mock.Mock(returncode=0)
        with mock.patch("subprocess.run", fake_run), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(menu.install_version("9.9.9"))
        installs = [kwargs for command, kwargs in calls if command[0] == "bash" and command[1] != "-n"]
        self.assertEqual(len(installs), 1)
        self.assertEqual(installs[0].get("cwd"), "/")


class DeepJson(unittest.TestCase):
    """А2: очень глубокий JSON (файл или чужой ответ) не роняет меню трассировкой."""

    def test_ssh_keys_file_with_deep_nesting_reads_as_empty(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            menu.SSH_KEYS_FILE = Path(tmp) / "ssh-keys.json"
            menu.SSH_KEYS_FILE.write_text(DEEP, encoding="utf-8")
            self.assertEqual(menu.load_ssh_keys(), [])

    def test_owner_parsers_survive_deep_answers(self):
        menu = load_menu()
        for parser in (menu.parse_ripe_owner, menu.parse_whois_owner, menu.parse_rdap_owner):
            with self.subTest(parser=parser.__name__):
                parser(DEEP)

    def test_updater_asn_parser_stops_with_a_message_not_a_traceback(self):
        text = (ROOT / "build" / "update-fw.sh").read_text(encoding="utf-8")
        body = re.search(r"asn_prefixes\(\) \{.*?<<'PY'\n(.*?)\nPY\n\}", text, re.S).group(1)
        with tempfile.TemporaryDirectory() as tmp:
            source, target = Path(tmp) / "in.json", Path(tmp) / "out"
            source.write_text(DEEP, encoding="utf-8")
            result = subprocess.run(["python3", "-I", "-", "AS1", str(source), str(target), "8", "16"],
                                    input=body, text=True, capture_output=True)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)


class SummaryLine(unittest.TestCase):
    """А3: итоговая красная строка не печатает управляющие символы из чужих списков."""

    def test_final_error_line_has_no_control_characters(self):
        text = run_updater("r5_esc", TEST_TRUSTED="\x1b[2J\x07bad entry")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)

    def test_normal_summary_is_unchanged(self):
        text = run_updater("r5_plain")
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)


class RollbackTimers(unittest.TestCase):
    """А4: таймеры отката точные: у systemd по умолчанию точность минута, а они нужны, когда меню убито."""

    def test_both_rollback_timers_have_accuracy_one_second(self):
        source = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        calls = re.findall(r'subprocess\.run\(\["systemd-run"[^\]]*?"--rollback"[^\]]*?\]', source, re.S)
        self.assertEqual(len(calls), 2)
        for call in calls:
            self.assertIn("--timer-property=AccuracySec=1s", call)


class SshPortAndApiPorts(unittest.TestCase):
    """Б3 и Б2: SSH-порт в API_PORTS останавливает применение; предупреждение про GEO_PORTS понимает диапазоны и запятые."""

    def test_ssh_port_in_api_ports_stops_the_update(self):
        for index, ports in enumerate(("22", "22,2222", "2222 22", "20-30", "1-1024")):
            with self.subTest(ports=ports):
                text = run_updater(f"r5_api_{index}", TEST_CONF_APPEND=API_CONF.format(ports=ports))
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("входит в API_PORTS", text)
                self.assertIn("правила не менялись", text)

    def test_other_api_ports_are_fine(self):
        for index, ports in enumerate(("2222", "2200-2300", "8443,2222")):
            with self.subTest(ports=ports):
                text = run_updater(f"r5_apiok_{index}", TEST_CONF_APPEND=API_CONF.format(ports=ports))
                self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)
                self.assertNotIn("входит в API_PORTS", text)

    def test_the_check_follows_the_real_ssh_port(self):
        text = run_updater("r5_api_ssh_2222", STUB_SSH_PORT="2222", TEST_CONF_APPEND=API_CONF.format(ports="2222"))
        self.assertIn("порт SSH 2222 входит в API_PORTS", text)
        text = run_updater("r5_api_ssh_2200", STUB_SSH_PORT="2200", TEST_CONF_APPEND=API_CONF.format(ports="2222"))
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)

    def test_geo_ports_warning_understands_ranges_and_commas(self):
        for index, ports in enumerate(("22 443", "443,22", "20-30", "1-1024 443")):
            with self.subTest(ports=ports):
                text = run_updater(f"r5_geo_{index}", TEST_CONF_APPEND=f'GEO_PORTS="{ports}"')
                self.assertIn("порт SSH 22 входит в GEO_PORTS", text)

    def test_no_false_warning_for_other_geo_ports(self):
        for index, ports in enumerate(("443", "443 8443", "2000-3000", "443,8443")):
            with self.subTest(ports=ports):
                text = run_updater(f"r5_geook_{index}", TEST_CONF_APPEND=f'GEO_PORTS="{ports}"')
                self.assertNotIn("входит в GEO_PORTS", text)


class GeoBaseByAddresses(unittest.TestCase):
    """Б4: геобаза проверяется не только по числу строк, но и по числу адресов."""
    SAME = "384000"  # 1500 сетей /24 в тестовой геобазе

    def test_same_size_passes(self):
        text = run_updater("r5_geo_same", TEST_GEO_ADDRS=self.SAME)
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)
        self.assertNotIn("числа адресов", text)

    def test_much_bigger_than_before_is_rejected(self):
        text = run_updater("r5_geo_big", TEST_GEO_ADDRS="1000")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("аномальное изменение числа адресов RU IPv4", text)

    def test_much_smaller_than_before_is_rejected(self):
        text = run_updater("r5_geo_small", TEST_GEO_ADDRS="100000000")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("аномальное изменение числа адресов RU IPv4", text)

    def test_same_number_of_lines_but_a_huge_network_is_rejected(self):
        text = run_updater("r5_geo_wide", TEST_GEO_WIDE="80.0.0.0/8", TEST_GEO_ADDRS=self.SAME)
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("аномальное изменение числа адресов RU IPv4", text)

    def test_broken_file_is_skipped_with_a_warning(self):
        text = run_updater("r5_geo_broken", TEST_GEO_ADDRS="abc")
        self.assertIn("geo.addrs повреждён", text)
        self.assertIn("ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ — проверка прошла", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_first_run_after_the_update_has_nothing_to_compare(self):
        text = run_updater("r5_geo_first")
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)
        self.assertNotIn("geo.addrs", text)

    def test_number_is_saved_next_to_geo_count(self):
        run_updater("r5_geo_save", dry=False)
        fw = sandbox("r5_geo_save")
        self.assertEqual((fw / "geo.addrs").read_text().strip(), self.SAME)
        self.assertTrue((fw / "geo.count").is_file())

    def test_unconfirmed_apply_keeps_it_pending(self):
        run_updater("r5_geo_pending", dry=False, FW_PENDING="1")
        fw = sandbox("r5_geo_pending")
        self.assertEqual((fw / "geo.addrs.pending").read_text().strip(), self.SAME)
        self.assertFalse((fw / "geo.addrs").exists())
        self.assertTrue((fw / "geo.count.pending").is_file())


class AsnGrowth(unittest.TestCase):
    """Б5: ответ по ASN сравнивается с кэшем, как списки сканеров."""

    def test_a_swollen_answer_is_replaced_by_the_cache(self):
        huge = "11.0.0.0/8 12.0.0.0/8"  # 2^25 адресов: ровно предел источника, но во много раз больше кэша
        text = run_updater("r5_asn_huge", CACHE_ASN="1", SCEN_RIPE_PREFIXES=huge)
        self.assertIn("аномальный размер списка AS61280", text)
        self.assertIn("использую кэш", text)
        self.assertNotIn("сейчас нет анонсов", text)

    def test_a_normal_change_is_accepted(self):
        text = run_updater("r5_asn_normal", CACHE_ASN="1", SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        self.assertNotIn("аномальный размер списка AS", text)
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)

    def test_without_a_cache_there_is_nothing_to_compare(self):
        text = run_updater("r5_asn_nocache", SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        self.assertNotIn("аномальный размер списка AS", text)


class GeoAddrsFollowsGeoCount(unittest.TestCase):
    """Б4: geo.addrs снимается, подтверждается, откатывается и чистится вместе с geo.count."""
    TOKEN = "e" * 32

    def setUp(self):
        self.menu = load_menu()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.menu.DIRECTORY = self.dir
        self.menu.LOCAL_CONFIG = self.dir / "local.conf"
        self.menu.quiet = lambda *command: True
        self.menu.command_output = lambda *command: "table inet fw { }\n"
        self.menu.ssh_client = lambda: None
        self.menu.warn_reverse_proxy = lambda: None
        self.menu.ask_wide_networks = lambda: False
        self.menu.confirm_timeout = lambda: 5
        self.menu.ask_prerouting_hook = lambda: False
        self.menu.clear_stale_rollbacks = lambda: True
        self.menu.NFT_DROPIN = self.dir / "dropin.conf"
        self.menu.NFT_DROPIN.write_text("x\n")
        (self.dir / "fw.nft").write_text("OLD\n")
        (self.dir / "geo.count").write_text("1\n")
        (self.dir / "geo.addrs").write_text("100\n")
        (self.dir / "fw.conf").write_text('GEO_PORTS="443"\nHOOK="input"\n')
        self.snapshots = []

    def apply(self, confirmed):
        self.menu.ask_confirmation = lambda timeout: confirmed

        def run(command, *args, **kwargs):
            if str(command[0]).endswith("update-fw.sh"):  # так при FW_PENDING=1 пишет сам update-fw.sh
                self.snapshots = sorted(path.name for path in self.dir.glob(".rollback-*/geo.addrs"))
                (self.dir / "fw.nft.pending").write_text("NEW\n")
                (self.dir / "geo.count.pending").write_text("2\n")
                (self.dir / "geo.addrs.pending").write_text("200\n")
            return mock.Mock(returncode=0, stdout="")
        out = io.StringIO()
        with mock.patch("builtins.input", return_value="да"), mock.patch("subprocess.run", run), \
                contextlib.redirect_stdout(out):
            self.menu.apply_rules()
        return out.getvalue()

    def test_snapshot_is_taken_before_the_update(self):
        self.apply(True)
        self.assertEqual(len(self.snapshots), 1)

    def test_confirmation_makes_the_new_number_current(self):
        self.apply(True)
        self.assertEqual((self.dir / "geo.addrs").read_text(), "200\n")
        self.assertFalse((self.dir / "geo.addrs.pending").exists())
        self.assertEqual((self.dir / "geo.count").read_text(), "2\n")

    def test_refusal_brings_the_old_number_back(self):
        self.apply(False)
        self.assertEqual((self.dir / "geo.addrs").read_text(), "100\n")
        self.assertFalse((self.dir / "geo.addrs.pending").exists())
        self.assertEqual((self.dir / "fw.nft").read_text(), "OLD\n")

    def prepare_rollback(self, snapshots):
        state = self.dir / (".rollback-" + self.TOKEN)
        state.mkdir()
        (state / "settings").mkdir()
        (state / "settings" / ".complete").write_text("1\n")
        if snapshots:
            (state / "fw.nft").write_text("OLD")
            (state / "geo.count").write_text("7")
            (state / "geo.addrs").write_text("700")
        (self.dir / "fw.nft").write_text("NEW")
        (self.dir / "geo.count").write_text("9")
        (self.dir / "geo.addrs").write_text("900")
        (self.dir / "geo.addrs.pending").write_text("901")
        (self.dir / "confirmed").mkdir()
        self.menu.quiet = lambda *command: False
        self.menu.restore_settings = lambda source: []
        return state

    def test_rollback_restores_the_snapshot(self):
        state = self.prepare_rollback(True)
        with mock.patch("subprocess.run"), contextlib.redirect_stdout(io.StringIO()):
            self.menu.rollback_rules(self.TOKEN)
        self.assertEqual((self.dir / "geo.addrs").read_text(), "700")
        self.assertFalse((self.dir / "geo.addrs.pending").exists())
        self.assertFalse(state.exists())

    def test_rollback_without_a_snapshot_removes_the_file(self):
        self.prepare_rollback(False)
        with mock.patch("subprocess.run"), contextlib.redirect_stdout(io.StringIO()):
            self.menu.rollback_rules(self.TOKEN)
        self.assertFalse((self.dir / "geo.addrs").exists())
        self.assertFalse((self.dir / "geo.addrs.pending").exists())


class RollbackCopies(unittest.TestCase):
    """Б9: установщик хранит не больше 10 копий отката."""

    def test_only_the_ten_newest_copies_stay(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        start = text.index("  # Копий отката хранится не больше 10")
        end = text.index("done || true\n", start) + len("done || true\n")
        snippet = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fw-rollbacks"
            root.mkdir()
            names = [f"upgrade.{chr(65 + index) * 8}" for index in range(13)]
            for index, name in enumerate(names):
                path = root / name
                path.mkdir()
                (path / "fw-menu").write_text("x")
                os.utime(path, (1_000_000 + index * 100, 1_000_000 + index * 100))
            (root / "upgrade.keep").mkdir()  # чужое имя не трогаем, даже самое старое
            os.utime(root / "upgrade.keep", (1, 1))
            (root / "notes.txt").write_text("x")
            subprocess.run(["bash", "-c", f'backup="{root / names[-1]}"\n' + snippet.replace("/root/fw-rollbacks", str(root))], check=True)
            left = sorted(path.name for path in root.iterdir())
        self.assertEqual(left, sorted(names[3:] + ["upgrade.keep", "notes.txt"]))

    def test_few_copies_are_not_touched(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        start = text.index("  # Копий отката хранится не больше 10")
        end = text.index("done || true\n", start) + len("done || true\n")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "fw-rollbacks"
            root.mkdir()
            for index in range(10):
                (root / f"upgrade.{chr(65 + index) * 8}").mkdir()
            subprocess.run(["bash", "-c", f'backup="{root / ("upgrade." + "J" * 8)}"\n' + text[start:end].replace("/root/fw-rollbacks", str(root))], check=True)
            self.assertEqual(len(list(root.iterdir())), 10)


class RollbackListFromGithub(unittest.TestCase):
    """Вкладка «Откатить скрипт → Установить версию с GitHub»: три самые новые версии, кроме установленной."""
    RELEASES = [{"version": version, "items": ["Фикс " + version]}
                for version in ("1.11.0", "1.10.0", "1.9.1", "1.9.0", "1.8.1", "1.8.0")]

    def listing(self, installed, releases=None):
        menu = load_menu()
        menu.FW_VERSION = installed
        menu.load_releases = lambda: releases or self.RELEASES
        menu.install_version = lambda version: self.fail("ничего устанавливать не должны")
        out = io.StringIO()
        with mock.patch("builtins.input", return_value=""), contextlib.redirect_stdout(out):
            menu.rollback_remote()
        return re.findall(r"^\d+\. (\S+)", out.getvalue(), re.M)

    def test_three_newest_without_the_installed_one(self):
        self.assertEqual(self.listing("1.11.0"), ["1.10.0", "1.9.1", "1.9.0"])

    def test_an_old_installation_sees_the_three_newest_too(self):
        self.assertEqual(self.listing("1.8.1"), ["1.11.0", "1.10.0", "1.9.1"])

    def test_beta_that_is_not_in_the_list_does_not_hide_anything(self):
        self.assertEqual(self.listing("1.11.1"), ["1.11.0", "1.10.0", "1.9.1"])

    def test_fewer_than_three_are_all_shown(self):
        self.assertEqual(self.listing("1.11.0", self.RELEASES[:2]), ["1.10.0"])


if __name__ == "__main__":
    unittest.main()

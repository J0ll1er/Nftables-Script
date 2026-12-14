"""1.11.1, день 9: находки прогона агента (один разборщик адресов для trusted, LAN_ALLOW, API_ALLOW и extra.txt; порты-имена только для UDP,
табуляция и перевод строки в портах; ключ после опций в authorized_keys; BOM и каталог на месте кэша; ошибка записи вывода меню,
неизвестный аргумент, Ctrl+C; адрес панели в установщике; кэш версии)."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r9", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
MENU_PATH = ROOT / "build" / "fw-menu"


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=True, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def rules_of(name):
    return (ROOT / "t" / name / "fw" / "fw.nft").read_text(encoding="utf-8")


def set_elements(rules, name):
    match = re.search(r"set " + name + r" \{[^}]*?elements = \{ ([^}]*) \}", rules, re.S)
    return sorted(match.group(1).replace(" ", "").split(",")) if match else []


class OneAddressParser(unittest.TestCase):
    """№1, №8: адрес из trusted или LAN_ALLOW не теряется молча: он попадает в набор или обновление останавливается с указанием записи."""

    def trusted(self, name, text):
        run_updater(name, dry=False, TEST_TRUSTED=text)
        return rules_of(name)

    def test_unicode_spaces_around_an_address(self):
        for index, text in enumerate(("198.51.100.7 # дом", "198.51.100.7　", " 198.51.100.7")):
            with self.subTest(text=text):
                self.assertIn("198.51.100.7", set_elements(self.trusted(f"r9_nbsp_{index}", text), "tr4"))

    def test_ipv6_with_a_dotted_tail_reaches_the_set(self):
        rules = self.trusted("r9_nat64", "64:ff9b::198.51.100.7")
        self.assertEqual(set_elements(rules, "tr6"), ["64:ff9b::c633:6407"])

    def test_mapped_forms_reach_the_ipv4_set(self):
        rules = self.trusted("r9_mapped", "::ffff:198.51.100.8\n0::ffff:cb00:710a\n2001:db8::/32")
        self.assertIn("198.51.100.8", set_elements(rules, "tr4"))
        self.assertIn("203.0.113.10", set_elements(rules, "tr4"))
        self.assertIn("2001:db8::/32", set_elements(rules, "tr6"))

    def test_ddns_names_are_still_allowed(self):
        text = run_updater("r9_ddns", TEST_TRUSTED="198.51.100.7\nhome.example.com")
        self.assertNotIn("не похожа на адрес", text)

    def test_zero_padded_prefix_stops_the_update_with_the_record(self):
        text = run_updater("r9_pref", TEST_TRUSTED="198.51.100.0/024")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("198.51.100.0/024", text)
        self.assertIn("запись", text)

    def test_lan_allow_zero_padded_prefix_stops_the_update(self):
        text = run_updater("r9_lan08", TEST_LAN="10.0.0.0/08")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("LAN_ALLOW", text)

    def test_lan_allow_good_forms(self):
        run_updater("r9_lan_ok", dry=False, TEST_LAN="10.0.0.0/8, ::ffff:172.16.0.0/108\t192.168.1.1")
        self.assertEqual(set_elements(rules_of("r9_lan_ok"), "lan4"), ["10.0.0.0/8", "172.16.0.0/12", "192.168.1.1"])

    def test_non_utf8_byte_gives_the_record_not_a_codec_message(self):
        text = run_updater("r9_cp1251", TEST_TRUSTED="198.51.100.7\udcd0")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertNotIn("codec", text)

    def test_extra_junk_names_the_file_and_the_record(self):
        text = run_updater("r9_extra_junk", TEST_EXTRA="203.0.113.0/24\njunk")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("extra.txt", text)
        self.assertIn("запись 2", text)
        self.assertNotIn("does not appear", text)

    def test_extra_wide_mapped_network_is_called_wide(self):
        text = run_updater("r9_extra_wide", TEST_EXTRA="::ffff:203.0.113.9/96")
        self.assertIn("закрыла бы весь интернет", text)
        self.assertIn("код возврата: 0", text)


class ApiAllowAsNftReadsIt(unittest.TestCase):
    """№2: запись, которую nft прочитал бы как другой адрес (ведущие нули), не проходит; широкие сети названы широкими."""

    def api(self, name, allow, dry=True):
        return run_updater(name, dry=dry, TEST_CONF_APPEND=f'API_PORTS="2222"\nAPI_ALLOW="{allow}"')

    def test_refused_forms(self):
        for index, allow in enumerate(("198.51.100.010", "::ffff:198.51.100.010", "fe80::1%eth0", "198.51.100.7 junk", "999.1.1.1")):
            with self.subTest(allow=allow):
                text = self.api(f"r9_api_bad_{index}", allow)
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("API_ALLOW", text)

    def test_whole_internet_is_wide_not_empty(self):
        for index, allow in enumerate(("0.0.0.0/0", "::/0", "::ffff:0:0/96")):
            with self.subTest(allow=allow):
                text = self.api(f"r9_api_wide_{index}", allow)
                self.assertIn("слишком широкая", text)
                self.assertNotIn("пустой", text)

    def test_good_forms(self):
        self.api("r9_api_ok", "198.51.100.7,::ffff:198.51.100.8 64:ff9b::198.51.100.9\t198.51.100.0/24", dry=False)
        rules = rules_of("r9_api_ok")
        self.assertEqual(set_elements(rules, "ap4"), ["198.51.100.0/24", "198.51.100.7", "198.51.100.8"])
        self.assertEqual(set_elements(rules, "ap6"), ["64:ff9b::c633:6409"])


class PortNamesAndSpaces(unittest.TestCase):
    """№3: всё, что принимал 1.11.0 и читает nft, проходит: имена только для UDP, табуляция и перевод строки между портами."""

    def test_legit_forms_pass(self):
        forms = ("443", "443 8443", "443,8443", "2200-2300", "https", "http-alt", "ntp", "netbios-ns 443", "domain", "0x1bb",
                 "$'443\\t8443'", "$'443\\n8443'", "'443  8443'")
        for index, ports in enumerate(forms):
            with self.subTest(ports=ports):
                value = ports if ports.startswith(("$", "'")) else f"'{ports}'"
                text = run_updater(f"r9_form_{index}", TEST_CONF_APPEND=f"GEO_PORTS={value}")
                self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_names_reach_nft_as_numbers(self):
        run_updater("r9_nums", dry=False, TEST_CONF_APPEND="GEO_PORTS='ntp 443'")
        self.assertIn("{ 123,443 }", rules_of("r9_nums"))

    def test_ssh_port_on_the_second_line_is_seen(self):
        text = run_updater("r9_ssh_nl", TEST_CONF_APPEND="GEO_PORTS=$'443\\n22'")
        self.assertIn("порт SSH 22 входит в GEO_PORTS", text)

    def test_still_refused(self):
        for index, ports in enumerate(("'026'", "'0022'", "'30-20'", "'70000'", "'\"ssh\"'")):
            with self.subTest(ports=ports):
                text = run_updater(f"r9_refused_{index}", TEST_CONF_APPEND=f"GEO_PORTS={ports}")
                self.assertIn("ИТОГ: ОШИБКА", text)

    def test_menu_understands_udp_only_names_and_new_lines(self):
        menu = load_menu()
        self.assertEqual(menu.port_set("ntp 443"), {123, 443})
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "fw.conf").write_text("GEO_PORTS=$'443\\n22'\nAPI_PORTS='2222\t2223'\n", encoding="utf-8")
            with mock.patch.object(menu, "DIRECTORY", Path(tmp)):
                geo, api, hook = menu.configured_ports()
        self.assertEqual((geo, api), ({443, 22}, {2222, 2223}))


class KeyAfterOptions(unittest.TestCase):
    """№4: слова «ssh-…» в кавычках поля опций не принимаются за ключ."""

    def test_blob(self):
        menu = load_menu()
        cases = {
            'command="true ssh-ed25519 AAAAvictim x" ssh-ed25519 AAAAother admin2': "AAAAother",
            'from="10.0.0.1",command="echo ssh-rsa X" ssh-ed25519 AAAAreal': "AAAAreal",
            "restrict ssh-ed25519 AAAAreal": "AAAAreal",
            "ssh-ed25519 AAAAplain host": "AAAAplain",
            "sk-ssh-ed25519@openssh.com AAAAsk c": "AAAAsk",
            "# ssh-ed25519 AAAAcomment x": "",
            "ssh-ed25519": "",
        }
        for line, blob in cases.items():
            with self.subTest(line=line):
                self.assertEqual(menu.public_key_blob(line), blob)

    def test_removing_one_key_keeps_the_line_of_another_admin(self):
        menu = load_menu()
        other = 'command="true ssh-ed25519 AAAAvictim x" ssh-ed25519 AAAAother admin2'
        original = f"ssh-ed25519 AAAAvictim x\n{other}\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "authorized_keys"
            path.write_text(original, encoding="utf-8")
            os.chmod(path, 0o600)
            with mock.patch.object(menu, "authorized_keys_path", return_value=path):
                menu.remove_authorized_key(os.environ.get("USER") or "root", "ssh-ed25519 AAAAvictim x")
            self.assertEqual(path.read_text(encoding="utf-8"), other + "\n")


class CacheOddities(unittest.TestCase):
    """№5, №6: кэш с BOM при живом источнике не «повреждён»; каталог на месте кэша не даёт ложного «удалён» и ошибки сохранения."""

    def test_bom_cache_with_a_live_source(self):
        text = run_updater("r9_bom_live", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="﻿192.0.2.1\n192.0.2.9")
        self.assertNotIn("повреждён", text)

    def test_directory_instead_of_a_cache_with_a_live_source(self):
        text = run_updater("r9_dir_live", dry=False, TEST_CACHE_DIR="censys_v4.txt")
        self.assertIn("лежит каталог", text)
        self.assertNotIn("повреждён и удалён", text)
        self.assertNotIn("не сохранился кэш", text)

    def test_directory_instead_of_a_cache_with_a_dead_source(self):
        text = run_updater("r9_dir_dead", SCEN_LISTS="down", TEST_CACHE_DIR="censys_v4.txt")
        self.assertIn("лежит каталог", text)
        self.assertNotIn("повреждён и удалён", text)


class MenuOutputAndArguments(unittest.TestCase):
    """№7, №10, №11: ошибка записи вывода, Ctrl+C и неизвестный аргумент."""

    def sh(self, body):
        return subprocess.run(["bash", "-c", body], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    def test_full_disk_on_stdout(self):
        result = self.sh(f"python3 -I {MENU_PATH} --version >/dev/full; echo status=$?")
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("Errno 28", result.stderr)

    def test_unknown_argument_does_not_open_the_menu(self):
        result = self.sh(f"python3 -I {MENU_PATH} --help; echo status=$?")
        self.assertIn("status=2", result.stdout)
        self.assertIn("Неизвестный аргумент", result.stderr)

    def test_known_arguments_still_work(self):
        result = self.sh(f"python3 -I {MENU_PATH} --version; echo status=$?")
        self.assertIn("1.11.1", result.stdout)
        self.assertIn("status=0", result.stdout)

    def test_ctrl_c_is_quiet(self):
        # Ctrl+C приходит в самой работе меню (не в момент запуска интерпретатора): без трассировки, код 130.
        code = ("import runpy, subprocess, sys\n"
                f"sys.argv = ['fw-menu', '--refresh-latest']\n"
                "def interrupted(*args, **kwargs):\n"
                "    raise KeyboardInterrupt\n"
                "subprocess.run = interrupted\n"
                "import urllib.request\n"
                "urllib.request.urlopen = interrupted\n"
                f"runpy.run_path({str(MENU_PATH)!r}, run_name='__main__')\n")
        result = subprocess.run(["python3", "-I", "-c", code], text=True, capture_output=True, timeout=60)
        self.assertEqual(result.returncode, 130, result.stderr[-300:])
        self.assertNotIn("KeyboardInterrupt", result.stdout + result.stderr)
        self.assertNotIn("Traceback", result.stdout + result.stderr)


class PanelAddressInTheInstaller(unittest.TestCase):
    """№9: запятые принимаются, зона интерфейса отклоняется, повторы схлопываются; №10: Ctrl+C в установщике."""

    def run_check(self, *values):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        marker = "panel_ip=$(python3 -I - \"${panel_list[@]}\" <<'PY'\n"
        start = text.index(marker) + len(marker)
        return subprocess.run(["python3", "-I", "-c", text[start:text.index("\nPY\n", start)], *values], text=True, capture_output=True)

    def test_commas_and_duplicates(self):
        result = self.run_check("198.51.100.7,198.51.100.8", "198.51.100.7", "::ffff:198.51.100.8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["198.51.100.7", "198.51.100.8"])

    def test_zone_is_refused(self):
        result = self.run_check("fe80::1%eth0")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Адрес панели не распознан", result.stderr)

    def test_the_installer_has_a_quiet_ctrl_c(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        self.assertIn("trap 'echo; echo \"Установка прервана (Ctrl+C)", text)


class VersionCacheParts(unittest.TestCase):
    """№13: неверное время проверки не уносит правильную версию; цифры версии только ASCII."""

    def read(self, text):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest-version.json"
            path.write_text(text, encoding="utf-8")
            menu.MOTD_CACHE = path
            return menu.load_latest_cache()

    def test_odd_checked_keeps_the_version(self):
        for value in ("[1]", "null", '{"a": 1}', '"x"', "9" * 400):
            with self.subTest(value=value):
                self.assertEqual(self.read('{"version": "1.11.2", "checked": ' + value + "}"), ("1.11.2", 0.0))

    def test_non_ascii_digits_are_not_a_version(self):
        self.assertEqual(self.read('{"version": "١.١١.٢", "checked": 0}'), ("", 0.0))

    def test_garbage_file(self):
        for text in ("[]", "not json", ""):
            with self.subTest(text=text):
                self.assertEqual(self.read(text), ("", 0.0))

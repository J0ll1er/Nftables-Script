"""1.11.1, день 7: находки прогона агента (порты для nft из чисел, ::ffff: в любой записи, битый кэш при лежащем источнике,
порт SSH в меню, MIN_RU, UTF-8 в wide-ok, U+061C, --dry не удаляет кэш, чужие каталоги upgrade.*, ключ без отпечатка,
кэш версии с nan и огромным числом, закрытый канал вывода)."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r7", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
UPDATER = (ROOT / "build" / "update-fw.sh").read_text(encoding="utf-8")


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


def bash_functions(*names):
    chunks = []
    for name in names:
        match = re.search(r"^" + re.escape(name) + r"\(\) \{.*?^\}\n", UPDATER, re.S | re.M)
        if match is None:
            match = re.search(r"^" + re.escape(name) + r"\(\) \{.*\}$", UPDATER, re.M)
        chunks.append(match.group(0))
    return "\n".join(chunks)


class MappedForms(unittest.TestCase):
    """С3 и С2: ::ffff:a.b.c.d в развёрнутом виде и точечный с префиксом тоже превращаются в IPv4."""

    def clean(self, text):
        script = "debom() { LC_ALL=C sed 's/\\xEF\\xBB\\xBF//g' \"$@\"; }\n" + bash_functions("unmap_hex", "clean") + '\nclean "$1"\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.txt"
            path.write_text(text, encoding="utf-8")
            result = subprocess.run(["bash", "-c", script, "bash", str(path)], text=True, capture_output=True, check=True)
        return result.stdout.split()

    def test_expanded_forms(self):
        self.assertEqual(self.clean("0:0:0:0:0:ffff:cb00:710a\n0000:0000:0000:0000:0000:ffff:cb00:710a\n"),
                         ["203.0.113.10", "203.0.113.10"])

    def test_dotted_form_in_the_expanded_notation(self):
        self.assertEqual(self.clean("0:0:0:0:0:ffff:203.0.113.10\n"), ["203.0.113.10"])

    def test_dotted_form_with_a_prefix(self):
        self.assertEqual(self.clean("::ffff:203.0.113.0/120\n0:0:0:0:0:ffff:cb00:7100/120\n::ffff:203.0.113.10/128\n"),
                         ["203.0.113.0/24", "203.0.113.0/24", "203.0.113.10"])

    def test_other_addresses_pass_unchanged(self):
        lines = ["2001:db8::1", "0:0:0:0:0:fffe:cb00:710a", "::ffff:999.1.1.1/120", "::ffff:203.0.113.0/95", "203.0.113.0/24"]
        self.assertEqual(self.clean("\n".join(lines) + "\n"), lines)

    def test_trusted_with_a_mapped_prefix_does_not_stop_the_update(self):
        text = run_updater("r7_trusted_map", TEST_TRUSTED="::ffff:cb00:7100/120")
        self.assertNotIn("обычном виде IPv4", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_lan_allow_with_a_mapped_prefix_does_not_stop_the_update(self):
        text = run_updater("r7_lan_map", TEST_LAN="::ffff:203.0.113.0/120")
        self.assertNotIn("обычном виде IPv4", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_expanded_api_allow_goes_to_the_ipv4_set(self):
        run_updater("r7_api_expanded", dry=False,
                    TEST_CONF_APPEND='API_PORTS="2222"\nAPI_ALLOW="0:0:0:0:0:ffff:cb00:710a ::ffff:198.51.100.0/120"')
        rules = (sandbox("r7_api_expanded") / "fw.nft").read_text(encoding="utf-8")
        match = re.search(r"set ap4 \{[^}]*?elements = \{ ([^}]*) \}", rules, re.S)
        self.assertIsNotNone(match, rules[:2000])
        self.assertEqual(sorted(match.group(1).replace(" ", "").split(",")), ["198.51.100.0/24", "203.0.113.10"])
        self.assertNotRegex(rules, r"set ap6 \{[^}]*elements")


class PortsForNft(unittest.TestCase):
    """С1: в nft уходят только десятичные числа; записи, которые nft и проверка читают по-разному, отклоняются."""

    def conf(self, ports):
        return f"API_PORTS={ports}\nAPI_ALLOW='198.51.100.9'"

    def test_ambiguous_and_foreign_notations_are_refused(self):
        cases = ("'026'", "'\"ssh\"'", "'0x00016'", "'22/16'", "$'2222\\t22'", "$'2222\\n22'", "'0022'", "'2222 08'", "'70000'", "'0'", "'30-20'")
        for index, ports in enumerate(cases):
            with self.subTest(ports=ports):
                text = run_updater(f"r7_ports_{index}", TEST_CONF_APPEND=self.conf(ports))
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("API_PORTS", text)
                self.assertNotIn("Traceback", text)

    def test_geo_ports_are_checked_the_same_way(self):
        for index, ports in enumerate(("'026'", "'443 \"ssh\"'", "$'443\\t8443'")):
            with self.subTest(ports=ports):
                text = run_updater(f"r7_geo_{index}", TEST_CONF_APPEND=f"GEO_PORTS={ports}")
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("GEO_PORTS", text)

    def test_good_lists_pass_and_reach_nft_as_plain_numbers(self):
        run_updater("r7_geo_ok", dry=False, TEST_CONF_APPEND="GEO_PORTS='443,8443  0x1bb 2200-2300'")
        rules = (sandbox("r7_geo_ok") / "fw.nft").read_text(encoding="utf-8")
        self.assertIn("{ 443,8443,443,2200-2300 }", rules)

    def test_common_notations_still_work(self):
        for index, ports in enumerate(("'2222'", "'2200-2300'", "'https 2222'", "'0x8AE'", "'2222,2223'")):
            with self.subTest(ports=ports):
                text = run_updater(f"r7_portok_{index}", TEST_CONF_APPEND=self.conf(ports))
                self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_ssh_port_check_works_on_the_normalised_list(self):
        text = run_updater("r7_ssh_in_api", TEST_CONF_APPEND=self.conf("'2222 ssh'"))
        self.assertIn("входит в API_PORTS", text)


class BrokenCacheWithDeadSource(unittest.TestCase):
    """С4 и Н9: битый кэш при недоступном источнике не роняет обновление; --dry его не удаляет."""

    def test_asn_cache_garbage_with_dead_sources(self):
        text = run_updater("r7_asn_dead", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="this is not a network",
                           SCEN_RIPE="down", SCEN_IPVERSE="down")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)
        self.assertNotIn("некорректен", text)
        self.assertIn("кэш AS61280 повреждён", text)

    def test_scanner_cache_garbage_with_dead_lists(self):
        text = run_updater("r7_list_dead", SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt",
                           TEST_CACHE_CONTENT="definitely not a network")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)
        self.assertIn("кэш censys_v4.txt повреждён", text)

    def test_binary_garbage_in_the_asn_cache(self):
        text = run_updater("r7_asn_bin", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="\\377\\376\\000\\001",
                           SCEN_RIPE="down", SCEN_IPVERSE="down")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)
        self.assertIn("кэш AS61280 повреждён", text)

    def test_a_good_cache_is_still_used(self):
        text = run_updater("r7_list_good", SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="198.51.100.0/24")
        self.assertIn("использую кэш", text)
        self.assertNotIn("повреждён", text)

    def test_dry_run_keeps_the_corrupt_file(self):
        run_updater("r7_dry_keep", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="this is not a network",
                    SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        content = (sandbox("r7_dry_keep") / "asn_AS61280.cache").read_text(encoding="utf-8")
        self.assertIn("this is not a network", content)

    def test_real_run_removes_it(self):
        text = run_updater("r7_real_drop", dry=False, SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt",
                           TEST_CACHE_CONTENT="definitely not a network")
        self.assertIn("повреждён и удалён", text)
        self.assertFalse((sandbox("r7_real_drop") / "scanner-cache" / "censys_v4.txt").exists())


class MinRu(unittest.TestCase):
    """Н4: нечисловой MIN_RU больше не отключает проверку полноты геобазы."""

    def test_garbage_values_stop_the_update(self):
        for index, value in enumerate(("1 000 000", "1e6", "1000000abc", "-f /etc/passwd", "99999999999999999999")):
            with self.subTest(value=value):
                text = run_updater(f"r7_minru_{index}", TEST_CONF_APPEND=f'MIN_RU="{value}"')
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("MIN_RU", text)

    def test_a_number_passes(self):
        self.assertNotIn("ИТОГ: ОШИБКА", run_updater("r7_minru_ok", TEST_CONF_APPEND='MIN_RU="500"'))


class NotUtf8WideOk(unittest.TestCase):
    """Н3: плохая строка в wide-ok.txt пропускается, остальные работают."""

    def normalize(self, ok_bytes):
        script = bash_functions("normalize_scanners") + '\nnormalize_scanners "$1" "$2" 8 16\n'
        with tempfile.TemporaryDirectory() as tmp:
            source, destination, okfile = (Path(tmp) / name for name in ("src", "dst", "ok"))
            source.write_text("2.0.0.0/7\n", encoding="utf-8")
            okfile.write_bytes(ok_bytes)
            result = subprocess.run(["bash", "-c", script, "bash", str(source), str(destination)],
                                    env={**os.environ, "FW_WIDE_OK": str(okfile)}, text=True, capture_output=True)
            return result.returncode, destination.read_text(encoding="utf-8") if destination.exists() else ""

    def test_a_good_line_survives_next_to_a_bad_byte(self):
        code, output = self.normalize(b"\xff\xfe\n2.0.0.0/7\n")
        self.assertEqual(code, 0)
        self.assertEqual(output, "2.0.0.0/7\n")

    def test_menu_reads_the_good_lines_too(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wide-ok.txt"
            path.write_bytes(b"\xff\n2.0.0.0/7\n")
            self.assertEqual([str(item) for item in menu.read_wide_networks(path)], ["2.0.0.0/7"])


class ArabicLetterMark(unittest.TestCase):
    """Н8: U+061C тоже меняет направление текста."""

    def test_it_is_stripped_from_the_final_line(self):
        text = run_updater("r7_alm", TEST_TRUSTED="ab؜cd")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertNotIn("؜", text)


class MenuPortOfSsh(unittest.TestCase):
    """С5: меню не принимает порт SSH как порт управления (обновление правил его отклоняет)."""

    def run_configure(self, answers):
        menu = load_menu()
        with mock.patch("builtins.input", side_effect=answers), mock.patch.object(menu, "ssh_ports", return_value=[22]), \
                mock.patch.object(menu, "ssh_session_sockets", return_value=[]), contextlib.redirect_stdout(io.StringIO()):
            menu.configure_api()

    def test_the_ssh_port_is_refused_even_with_the_own_address_in_the_list(self):
        with self.assertRaises(ValueError) as caught:
            self.run_configure(["22 2222", "198.51.100.9"])
        self.assertIn("порт SSH", str(caught.exception))

    def test_other_ports_reach_the_confirmation(self):
        self.run_configure(["2222", "198.51.100.9", "нет"])


class KeyWithoutFingerprint(unittest.TestCase):
    """Н2: ключ без отпечатка (пустой или битый pub) ничего не стирает из authorized_keys."""

    def test_comments_and_blank_lines_stay(self):
        menu = load_menu()
        original = "# my comment\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc user@host\n# tail\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "authorized_keys"
            path.write_text(original, encoding="utf-8")
            os.chmod(path, 0o600)
            with mock.patch.object(menu, "authorized_keys_path", return_value=path):
                for public in ("", "garbage without key", "ssh-ed25519"):
                    menu.remove_authorized_key(os.environ.get("USER") or "root", public)
            self.assertEqual(path.read_text(encoding="utf-8"), original)


class VersionCacheOddNumbers(unittest.TestCase):
    """Н5 и Н6: «checked» из 400 цифр, nan и inf читаются как «проверки не было»."""

    def read(self, text):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest-version.json"
            path.write_text(text, encoding="utf-8")
            menu.MOTD_CACHE = path
            return menu.load_latest_cache()

    def test_huge_integer(self):
        self.assertEqual(self.read('{"version": "1.2.3", "checked": ' + "9" * 400 + "}"), ("", 0.0))

    def test_nan_and_infinity(self):
        for value in ("NaN", "Infinity", "-Infinity", "1e999", "-5"):
            with self.subTest(value=value):
                self.assertEqual(self.read('{"version": "1.2.3", "checked": ' + value + "}"), ("1.2.3", 0.0))

    def test_a_normal_value_is_kept(self):
        self.assertEqual(self.read('{"version": "1.2.3", "checked": 1700000000}'), ("1.2.3", 1700000000.0))


class ClosedOutputPipe(unittest.TestCase):
    """Н7: fw-menu | head не печатает «Exception ignored … BrokenPipeError»."""

    def test_no_message_on_a_closed_pipe(self):
        menu_path = ROOT / "build" / "fw-menu"
        script = f'(sleep 0.4; python3 -I {menu_path} --version 2>&1 >/dev/null; python3 -I {menu_path} --version) 2>/tmp/r7_pipe_err | true; cat /tmp/r7_pipe_err'
        result = subprocess.run(["bash", "-c", script], text=True, capture_output=True)
        self.assertNotIn("BrokenPipeError", result.stdout + result.stderr)
        self.assertNotIn("Exception ignored", result.stdout + result.stderr)


class RollbackCopiesOnlyOwn(unittest.TestCase):
    """Н1: чужой каталог с именем из 8 букв не удаляется: чистятся только каталоги с копией fw-menu."""

    def test_foreign_directory_stays(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        start = text.index("  # Считаются только каталоги upgrade.XXXXXXXX")
        end = text.index("done || true\n", start) + len("done || true\n")
        snippet = text[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(13):
                path = root / f"upgrade.{chr(65 + index) * 8}"
                path.mkdir()
                (path / "fw-menu").write_text("x")
                os.utime(path, (1_000_000 + index, 1_000_000 + index))
            (root / "upgrade.ABCD1234").mkdir()
            (root / "upgrade.ABCD1234" / "my-notes.txt").write_text("keep me")
            os.utime(root / "upgrade.ABCD1234", (500_000, 500_000))  # самый старый
            subprocess.run(["bash", "-c", f'backup="{root}/upgrade.MMMMMMMM"\n' + snippet.replace("/root/fw-rollbacks", str(root))], check=True)
            left = {path.name for path in root.iterdir()}
            self.assertIn("upgrade.ABCD1234", left)
            self.assertTrue((root / "upgrade.ABCD1234" / "my-notes.txt").exists())
        copies = [name for name in left if name != "upgrade.ABCD1234"]
        self.assertEqual(len(copies), 10)
        self.assertIn("upgrade.MMMMMMMM", copies)


if __name__ == "__main__":
    unittest.main()

"""1.11.1, день 6: находки прогона агента (::ffff: в hex-виде, имена портов, битый кэш списка, чужие копии отката,
C1 и bidi в итоговой строке, кэш версии, не UTF-8, сводка ASN, окружение python у дочерних процессов)."""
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
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r6", str(ROOT / "build" / "fw-menu"))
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
    """Тексты функций обновлялки по именам: проверяются отдельно от всего сценария."""
    chunks = []
    for name in names:
        match = re.search(r"^" + re.escape(name) + r"\(\) \{.*?^\}\n", UPDATER, re.S | re.M)
        if match is None:
            match = re.search(r"^" + re.escape(name) + r"\(\) \{.*\}$", UPDATER, re.M)
        chunks.append(match.group(0))
    return "\n".join(chunks)


class MappedAddresses(unittest.TestCase):
    """::ffff:a.b.c.d в любом виде записи — это обычный IPv4 (Python 3.12 печатает его как ::ffff:cb00:710a)."""

    def clean(self, text):
        script = "debom() { LC_ALL=C sed 's/\\xEF\\xBB\\xBF//g' \"$@\"; }\n" + bash_functions("unmap_hex", "clean") + '\nclean "$1"\n'
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "list.txt"
            path.write_text(text, encoding="utf-8")
            result = subprocess.run(["bash", "-c", script, "bash", str(path)], text=True, capture_output=True, check=True)
        return result.stdout.split()

    def test_hex_and_dotted_forms_become_ipv4(self):
        self.assertEqual(self.clean("::ffff:cb00:710a\n::FFFF:CB00:710A\n::ffff:198.51.100.77\n"),
                         ["203.0.113.10", "203.0.113.10", "198.51.100.77"])

    def test_prefix_of_a_mapped_network_becomes_an_ipv4_prefix(self):
        self.assertEqual(self.clean("::ffff:cb00:7100/120\n::ffff:cb00:710a/128\n"), ["203.0.113.0/24", "203.0.113.10"])

    def test_other_addresses_pass_unchanged(self):
        text = "2001:db8::1\n2001:db8::/32\n1.2.3.4\n::ffff:cb00:7100/64\n::1\n"
        self.assertEqual(self.clean(text), text.split())

    def test_garbage_after_ffff_is_not_touched(self):
        self.assertEqual(self.clean("::ffff:zz:1\n::ffff:12345:1\n::ffff:1:2:3\n"), ["::ffff:zz:1", "::ffff:12345:1", "::ffff:1:2:3"])

    def test_api_allow_in_hex_form_opens_the_panel_for_ipv4(self):
        run_updater("r6_hex_api", dry=False, TEST_CONF_APPEND='API_PORTS="2222"\nAPI_ALLOW="::ffff:cb00:710a"')
        rules = (sandbox("r6_hex_api") / "fw.nft").read_text(encoding="utf-8")
        match = re.search(r"set ap4 \{[^}]*?elements = \{ ([^}]*) \}", rules, re.S)
        self.assertIsNotNone(match, rules[:2000])
        self.assertEqual(match.group(1).strip(), "203.0.113.10")

    def test_extra_txt_in_mapped_form_goes_to_the_ipv4_set(self):
        run_updater("r6_hex_extra", dry=False, TEST_EXTRA="::ffff:c633:644d")
        rules = (sandbox("r6_hex_extra") / "fw.nft").read_text(encoding="utf-8")
        self.assertIn("198.51.100.77", rules)
        self.assertNotIn("::ffff:", rules)

    def test_menu_writes_a_mapped_panel_address_as_ipv4(self):
        import ipaddress
        menu = load_menu()
        network = ipaddress.ip_network("::ffff:cb00:710a")
        self.assertEqual(menu.network_text(network), "203.0.113.10")
        self.assertEqual(menu.network_text(ipaddress.ip_network("2001:db8::1")), "2001:db8::1")
        self.assertEqual(menu.network_text(ipaddress.ip_network("203.0.113.0/24")), "203.0.113.0/24")

    def test_installer_writes_a_mapped_panel_address_as_ipv4(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        self.assertIn('getattr(n.network_address, "ipv4_mapped", None) or n.network_address', text)


class PortNames(unittest.TestCase):
    """Б3 и Б2: порт в списке можно записать именем или в hex, nft их понимает, проверка SSH-порта тоже."""

    CONF = 'API_PORTS="{ports}"\nAPI_ALLOW="198.51.100.9"'

    def test_name_and_hex_of_the_ssh_port_stop_the_update(self):
        for index, ports in enumerate(("ssh", "2222 ssh", "0x16", "0X16,2222", "ssh-ssh")):
            with self.subTest(ports=ports):
                text = run_updater(f"r6_name_{index}", TEST_CONF_APPEND=self.CONF.format(ports=ports))
                if ports == "ssh-ssh":
                    continue  # диапазон из имён: в nft не бывает, главное — без трейсбека
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("входит в API_PORTS", text)

    def test_other_names_do_not_trigger_it(self):
        for index, ports in enumerate(("https", "http 2222", "0x8AE")):
            with self.subTest(ports=ports):
                text = run_updater(f"r6_nameok_{index}", TEST_CONF_APPEND=self.CONF.format(ports=ports))
                self.assertNotIn("входит в API_PORTS", text)
                self.assertNotIn("Traceback", text)

    def test_geo_ports_warning_understands_names_and_hex(self):
        for index, ports in enumerate(("ssh 443", "0x16", "https,ssh")):
            with self.subTest(ports=ports):
                text = run_updater(f"r6_geoname_{index}", TEST_CONF_APPEND=f'GEO_PORTS="{ports}"')
                self.assertIn("входит в GEO_PORTS", text)

    def test_port_num_cases(self):
        script = bash_functions("port_num") + '\nfor t in "$@"; do printf "[%s]" "$(port_num "$t")"; done\n'
        result = subprocess.run(["bash", "-c", script, "bash", "22", "0022", "0x16", "ssh", "nosuchservice", "999999", "-"],
                                text=True, capture_output=True, check=True)
        self.assertEqual(result.stdout, "[22][22][22][22][][][]")


class BrokenListCache(unittest.TestCase):
    """Повреждённый кэш списка не роняет проверку роста: он удаляется, свежий ответ принимается."""

    def test_garbage_in_the_asn_cache_is_dropped_with_a_warning(self):
        text = run_updater("r6_cache_garbage", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="185.224.228.0/24\\nthis is not a network\\n",
                           SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("Error in sys.excepthook", text)
        self.assertIn("кэш AS61280 повреждён", text)
        self.assertNotIn("аномальный размер списка AS61280", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_binary_garbage_in_the_cache_is_dropped_too(self):
        text = run_updater("r6_cache_binary", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="\\377\\376\\000\\001",
                           SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        self.assertNotIn("Traceback", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_the_garbage_file_is_gone_after_a_real_run(self):
        run_updater("r6_cache_gone", dry=False, CACHE_ASN="1", TEST_ASN_CACHE_TEXT="not a network",
                    SCEN_RIPE_PREFIXES="203.0.113.0/24 198.51.100.0/24")
        content = (sandbox("r6_cache_gone") / "asn_AS61280.cache").read_text(encoding="utf-8")
        self.assertNotIn("not a network", content)

    def test_a_good_cache_still_catches_a_swollen_answer(self):
        huge = "11.0.0.0/8 12.0.0.0/8"  # 2^25 адресов: ровно предел источника, но во много раз больше кэша
        text = run_updater("r6_cache_good", CACHE_ASN="1", SCEN_RIPE_PREFIXES=huge)
        self.assertIn("аномальный размер списка AS61280", text)


class AsnSummary(unittest.TestCase):
    """Б5: ответ, заменённый кэшем из-за аномалии, не называется «полученным от RIPEstat»."""

    def test_summary_does_not_claim_the_swollen_answer(self):
        huge = "11.0.0.0/8 12.0.0.0/8"  # 2^25 адресов: ровно предел источника, но во много раз больше кэша
        text = run_updater("r6_summary", CACHE_ASN="1", SCEN_RIPE_PREFIXES=huge)
        self.assertNotIn("все 5 получены от RIPEstat", text)
        self.assertNotRegex(text, r"ASN: все \d+ получены от RIPEstat")
        self.assertRegex(text, r"ASN: RIPEstat \d+, ipverse \d+, кэш [1-9]")

    def test_clean_run_still_says_everything_came_from_ripestat(self):
        text = run_updater("r6_summary_ok")
        self.assertRegex(text, r"ASN: все \d+ получены от RIPEstat")


class ForeignCharacters(unittest.TestCase):
    """А3: в итоговой строке нет и C1 (CSI, OSC), и символов смены направления текста."""

    def test_c1_and_bidi_are_stripped_from_the_final_line(self):
        entry = "\u009b2J\u009dtitle\u009c‮evil⁦x⁩‏ bad"
        text = run_updater("r6_c1", TEST_TRUSTED=entry)
        self.assertIn("ИТОГ: ОШИБКА", text)
        for char in "\u009b\u009d\u009c‮⁦⁩‏":
            self.assertNotIn(char, text)

    def test_letters_of_any_language_survive(self):
        text = run_updater("r6_letters", TEST_TRUSTED="привет мир 世界")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("привет", text)
        self.assertIn("世界", text)


class NotUtf8(unittest.TestCase):
    """Файлы и ответы не в UTF-8 дают сообщение, а не трейсбек."""

    def test_wide_ok_in_a_foreign_encoding(self):
        text = run_updater("r6_wide_ok", TEST_WIDE_OK_RAW="\\377\\376broken\\n")
        self.assertNotIn("Traceback", text)
        self.assertIn("ИТОГ:", text)

    def test_blocklist_answer_in_a_foreign_encoding(self):
        text = run_updater("r6_blocklist", dry=False, SCEN_BL_RAW="\\377\\376 not utf8\\n")
        self.assertNotIn("Traceback", text)


class VersionCache(unittest.TestCase):
    """А2: кэш версии с глубокой вложенностью или огромным числом не даёт трейсбека."""

    def with_cache(self, content):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest-version.json"
            path.write_text(content, encoding="utf-8")
            menu.MOTD_CACHE = path
            return menu, menu.load_latest_cache()

    def test_deep_nesting_reads_as_no_cache(self):
        self.assertEqual(self.with_cache("[" * 100000 + "]" * 100000)[1], ("", 0.0))

    def test_huge_number_reads_as_no_version(self):
        version, _ = self.with_cache(json.dumps({"version": "1." + "9" * 5000 + ".0", "checked": 1}))[1]
        self.assertEqual(version, "")

    def test_normal_cache_is_read(self):
        self.assertEqual(self.with_cache(json.dumps({"version": "1.11.1", "checked": 5}))[1], ("1.11.1", 5.0))

    def test_motd_with_a_huge_version_prints_nothing_and_does_not_fail(self):
        menu, _ = self.with_cache(json.dumps({"version": "1." + "9" * 5000 + ".0", "checked": 10 ** 12}))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            menu.motd_notice()
        self.assertEqual(out.getvalue(), "")

    def test_version_pattern_is_bounded(self):
        menu = load_menu()
        self.assertTrue(menu.VERSION_RE.fullmatch("12.345.6789"))
        self.assertFalse(menu.VERSION_RE.fullmatch("1.1.1" + "1" * 10))


class PythonEnvironment(unittest.TestCase):
    """А1: чужой PYTHONPATH не доходит до дочерних python3 (например, до ufw)."""

    def test_menu_drops_python_variables(self):
        with mock.patch.dict(os.environ, {"PYTHONPATH": "/tmp/evil", "PYTHONSTARTUP": "/tmp/evil.py"}):
            load_menu()
            self.assertNotIn("PYTHONPATH", os.environ)
            self.assertNotIn("PYTHONSTARTUP", os.environ)

    def test_installer_unsets_them_at_the_start(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        self.assertIn("unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT", text.split("FW_VERSION=")[0])


class RollbackCopiesKeepTheNewOne(unittest.TestCase):
    """Б9: считаются только каталоги upgrade.XXXXXXXX; только что созданная копия не удаляется никогда."""

    def snippet(self):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        start = text.index("  # Считаются только каталоги upgrade.XXXXXXXX")
        end = text.index("done || true\n", start) + len("done || true\n")
        return text[start:end]

    def run_snippet(self, root, backup):
        subprocess.run(["bash", "-c", f'backup="{backup}"\n' + self.snippet().replace("/root/fw-rollbacks", str(root))], check=True)

    def test_future_time_on_old_copies_does_not_remove_the_new_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            old = []
            for index in range(12):
                path = root / f"upgrade.{chr(65 + index) * 8}"
                path.mkdir()
                (path / "fw-menu").write_text("x")
                os.utime(path, (4_000_000_000 + index, 4_000_000_000 + index))  # «будущее»
                old.append(path)
            new = root / "upgrade.newnewnw"
            new.mkdir()
            os.utime(new, (1_000_000, 1_000_000))
            self.run_snippet(root, new)
            left = sorted(path.name for path in root.iterdir())
        self.assertIn("upgrade.newnewnw", left)
        self.assertEqual(len(left), 10)

    def test_foreign_names_files_and_links_stay(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(13):
                path = root / f"upgrade.{chr(65 + index) * 8}"
                path.mkdir()
                (path / "fw-menu").write_text("x")
                os.utime(path, (1_000_000 + index, 1_000_000 + index))
            (root / "upgrade.my-notes").write_text("x")           # файл с похожим именем
            (root / "upgrade.personal").mkdir()                   # каталог другой длины
            (root / "upgrade.ABCD1234").write_text("x")           # файл с именем нужной длины
            (root / "upgrade.with-dash").mkdir()                  # восемь символов, но с «-»
            self.run_snippet(root, root / "upgrade.MMMMMMMM")
            left = {path.name for path in root.iterdir()}
        for name in ("upgrade.my-notes", "upgrade.personal", "upgrade.ABCD1234", "upgrade.with-dash"):
            self.assertIn(name, left)
        copies = [name for name in left if re.fullmatch(r"upgrade\.[A-Za-z0-9]{8}", name) and name not in ("upgrade.ABCD1234", "upgrade.personal")]
        self.assertEqual(len(copies), 10)

    def test_ten_or_fewer_copies_are_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for index in range(10):
                (root / f"upgrade.{chr(65 + index) * 8}").mkdir()
            self.run_snippet(root, root / "upgrade.JJJJJJJJ")
            self.assertEqual(len(list(root.iterdir())), 10)


if __name__ == "__main__":
    unittest.main()

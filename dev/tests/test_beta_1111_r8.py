"""1.11.1, день 8: находки прогона агента (любые сжатия ::ffff:, байты не из UTF-8 в списках, BOM в кэше, порт-имена с дефисом,
ширина сетей в API_ALLOW и ::ffff: в меню и установщике, закрытый вывод, кэш версии из будущего, комментарий вместо ключа,
BOM в wide-ok, разбор портов в меню)."""
import importlib.machinery
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r8", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
UPDATER = (ROOT / "build" / "update-fw.sh").read_text(encoding="utf-8")
MENU_PATH = ROOT / "build" / "fw-menu"


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=True, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def bash_functions(*names):
    chunks = []
    for name in names:
        match = re.search(r"^" + re.escape(name) + r"\(\) \{.*?^\}\n", UPDATER, re.S | re.M)
        if match is None:
            match = re.search(r"^" + re.escape(name) + r"\(\) \{.*\}$", UPDATER, re.M)
        chunks.append(match.group(0))
    return "\n".join(chunks)


def clean(data, locale="C.UTF-8"):
    script = "debom() { LC_ALL=C sed 's/\\xEF\\xBB\\xBF//g' \"$@\"; }\n" + bash_functions("unmap_hex", "clean") + '\nclean "$1"\n'
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "list.txt"
        path.write_bytes(data)
        env = {k: v for k, v in os.environ.items() if not k.startswith("LC_")}
        env["LANG"] = locale
        result = subprocess.run(["bash", "-c", script, "bash", str(path)], capture_output=True, check=True, env=env)
    return result.stdout.decode().split()


class CompressedMappedForms(unittest.TestCase):
    """С1: любое сжатие «::» у ::ffff:… превращается в IPv4."""

    def test_compressions(self):
        lines = ["0::ffff:cb00:710a", "::0:ffff:cb00:710b", "0:0:0:0::ffff:203.0.113.12", "0::ffff:203.0.113.13",
                 "0:0::ffff:cb00:710e", "::ffff:cb00:710f"]
        self.assertEqual(clean(("\n".join(lines) + "\n").encode()),
                         ["203.0.113.10", "203.0.113.11", "203.0.113.12", "203.0.113.13", "203.0.113.14", "203.0.113.15"])

    def test_with_prefixes(self):
        self.assertEqual(clean(b"0::ffff:cb00:7100/120\n0:0:0:0::ffff:203.0.113.0/120\n"), ["203.0.113.0/24", "203.0.113.0/24"])

    def test_not_mapped_stays(self):
        lines = ["1::ffff:cb00:710a", ":::ffff:1.2.3.4", "2001:db8::1", "::1", "0:0::fffe:cb00:710a", "::ffff:1:2:3:4:5:6:7"]
        self.assertEqual(clean(("\n".join(lines) + "\n").encode()), lines)

    def test_trusted_with_a_compressed_form_reaches_the_ipv4_set(self):
        text = run_updater("r8_trusted_comp", TEST_TRUSTED="0::ffff:cb00:710a")
        self.assertNotIn("ИТОГ: ОШИБКА", text)


class NotUtf8Comment(unittest.TestCase):
    """С4: комментарий в CP1251 не съедает строку с адресом (системные службы работают в UTF-8)."""

    def test_line_with_a_cp1251_comment_survives(self):
        data = "203.0.113.10 # адрес панели\n198.51.100.0/24\n".encode("cp1251")
        self.assertEqual(clean(data), ["203.0.113.10", "198.51.100.0/24"])

    def test_invalid_bytes_inside_a_comment_only_line(self):
        self.assertEqual(clean(b"# \xe9\xff\n203.0.113.10\n"), ["203.0.113.10"])


class BomInTheCache(unittest.TestCase):
    """С3: кэш со знаком BOM не ломает сбор списка сканеров."""

    def test_asn_cache_with_bom(self):
        text = run_updater("r8_asn_bom", CACHE_ASN="1", TEST_ASN_CACHE_TEXT="\\357\\273\\277198.51.100.0/24\\n",
                           SCEN_RIPE="down", SCEN_IPVERSE="down")
        self.assertNotIn("некорректен", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_scanner_cache_with_bom(self):
        text = run_updater("r8_list_bom", SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt",
                           TEST_CACHE_CONTENT="﻿198.51.100.0/24")
        self.assertNotIn("некорректен", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)


class HyphenatedServiceNames(unittest.TestCase):
    """С5: http-alt, netbios-ns и другие имена с дефисом — имена, а не диапазоны."""

    def conf(self, ports):
        return f"API_PORTS='{ports}'\nAPI_ALLOW='198.51.100.9'"

    def test_names_with_a_hyphen_pass(self):
        for index, ports in enumerate(("http-alt", "http-alt 2222", "ftp-data")):
            with self.subTest(ports=ports):
                text = run_updater(f"r8_hy_{index}", TEST_CONF_APPEND=self.conf(ports))
                self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_the_name_reaches_nft_as_a_number(self):
        run_updater("r8_hy_nft", dry=False, TEST_CONF_APPEND="GEO_PORTS='http-alt'")
        rules = (ROOT / "t" / "r8_hy_nft" / "fw" / "fw.nft").read_text(encoding="utf-8")
        self.assertIn("8080", rules)

    def test_reversed_range_is_named_so(self):
        text = run_updater("r8_reversed", TEST_CONF_APPEND=self.conf("30-20"))
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("наоборот", text)
        self.assertNotIn("вне 1–65535", text)

    def test_real_ranges_still_work(self):
        self.assertNotIn("ИТОГ: ОШИБКА", run_updater("r8_range_ok", TEST_CONF_APPEND=self.conf("2200-2300")))


class ApiAllowWidth(unittest.TestCase):
    """С2: слишком широкие сети в API_ALLOW не принимаются, в том числе в записи ::ffff:."""

    def run_api(self, index, allow):
        return run_updater(f"r8_api_{index}", TEST_CONF_APPEND=f'API_PORTS="2222"\nAPI_ALLOW="{allow}"')

    def test_wide_networks_are_refused(self):
        for index, allow in enumerate(("::ffff:0:0/97", "::ffff:0:0/96", "0.0.0.0/1", "8.0.0.0/3", "::/6")):
            with self.subTest(allow=allow):
                text = self.run_api(index, allow)
                self.assertIn("ИТОГ: ОШИБКА", text)
                self.assertIn("API_ALLOW", text)
                self.assertNotIn("Traceback", text)

    def test_normal_networks_pass(self):
        for index, allow in enumerate(("10.0.0.0/8", "::ffff:198.51.100.0/120", "2001:db8::/32")):
            with self.subTest(allow=allow):
                self.assertNotIn("ИТОГ: ОШИБКА", self.run_api(10 + index, allow))


class MenuAndInstallerMappedNetworks(unittest.TestCase):
    """С2: ::ffff:a.b.c.d/N в меню и установщике проверяется как IPv4-сеть."""

    def test_menu_refuses_wide_mapped_networks(self):
        menu = load_menu()
        for value in ("::ffff:0:0/97", "::ffff:0:0/96", "::ffff:0:0/99"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                menu.parse_network(value)

    def test_menu_turns_a_mapped_network_into_ipv4(self):
        menu = load_menu()
        self.assertEqual(str(menu.parse_network("::ffff:203.0.113.0/120")), "203.0.113.0/24")
        self.assertEqual(str(menu.parse_network("2001:db8::/32")), "2001:db8::/32")

    def run_installer_check(self, *values):
        text = (REPO / "fw-install.sh").read_text(encoding="utf-8")
        start = text.index("panel_ip=$(python3 -I - \"${panel_list[@]}\" <<'PY'\n") + len("panel_ip=$(python3 -I - \"${panel_list[@]}\" <<'PY'\n")
        code = text[start:text.index("\nPY\n", start)]
        return subprocess.run(["python3", "-I", "-c", code, *values], text=True, capture_output=True)

    def test_installer_refuses_wide_panel_networks(self):
        for value in ("::ffff:0:0/97", "::ffff:0:0/96", "0.0.0.0/1", "::/3"):
            with self.subTest(value=value):
                result = self.run_installer_check(value)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Адрес панели не распознан", result.stderr)

    def test_installer_accepts_normal_ones(self):
        result = self.run_installer_check("203.0.113.10", "::ffff:198.51.100.7", "10.0.0.0/8")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.split(), ["203.0.113.10", "198.51.100.7", "10.0.0.0/8"])


class ClosedOutput(unittest.TestCase):
    """Н1 и Н2: закрытый канал и закрытый stdout не дают трейсбека, код выхода сохраняется."""

    def run_shell(self, body):
        return subprocess.run(["bash", "-c", body], text=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=60)

    def test_pipe_to_head_zero(self):
        result = self.run_shell(f"python3 -I {MENU_PATH} --version | head -0; echo status=${{PIPESTATUS[0]}}")
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("BrokenPipeError", result.stderr)
        self.assertIn("status=0", result.stdout)

    def test_closed_stdout(self):
        result = self.run_shell(f"python3 -I {MENU_PATH} --version >&-; echo status=$?")
        self.assertNotIn("Traceback", result.stderr)
        self.assertNotIn("AttributeError", result.stderr)
        self.assertIn("status=0", result.stdout)


class VersionCacheFromTheFuture(unittest.TestCase):
    """Н3: «checked» из будущего читается как «проверки не было»."""

    def read(self, text):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "latest-version.json"
            path.write_text(text, encoding="utf-8")
            menu.MOTD_CACHE = path
            return menu.load_latest_cache()

    def test_far_future(self):
        self.assertEqual(self.read('{"version": "1.2.3", "checked": 99999999999}'), ("1.2.3", 0.0))

    def test_a_recent_value_is_kept(self):
        import time
        value = time.time() - 60
        self.assertEqual(self.read('{"version": "1.2.3", "checked": %r}' % value), ("1.2.3", value))


class CommentIsNotAKey(unittest.TestCase):
    """Н4: строка-комментарий с «ssh-…» в authorized_keys не принимается за ключ."""

    def test_blob_of_a_comment_is_empty(self):
        menu = load_menu()
        self.assertEqual(menu.public_key_blob("# old: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc host"), "")
        self.assertEqual(menu.public_key_blob("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc host"), "AAAAC3NzaC1lZDI1NTE5AAAAIAbc")

    def test_comment_line_survives_removal(self):
        menu = load_menu()
        original = "# old: ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc host\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther other\n"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "authorized_keys"
            path.write_text(original, encoding="utf-8")
            os.chmod(path, 0o600)
            from unittest import mock
            with mock.patch.object(menu, "authorized_keys_path", return_value=path):
                menu.remove_authorized_key(os.environ.get("USER") or "root", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbc host")
            self.assertIn("# old:", path.read_text(encoding="utf-8"))


class WideOkWithBom(unittest.TestCase):
    """Н5: метка BOM в начале wide-ok.txt не портит первую запись."""

    def test_menu_reads_the_first_line(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            plain, bom = Path(tmp) / "a", Path(tmp) / "b"
            plain.write_text("2.0.0.0/7\n", encoding="utf-8")
            bom.write_text("﻿2.0.0.0/7\n", encoding="utf-8")
            self.assertTrue(menu.read_wide_networks(plain))
            self.assertEqual(menu.read_wide_networks(bom), menu.read_wide_networks(plain))


class MenuPortParsing(unittest.TestCase):
    """Н6: меню читает порты из fw.conf так же, как обновление правил."""

    def test_forms(self):
        menu = load_menu()
        self.assertEqual(menu.port_set("443,8443  0x16 http-alt"), {443, 8443, 22, 8080})
        self.assertEqual(menu.port_set("2200-2203"), {2200, 2201, 2202, 2203})
        self.assertEqual(menu.port_set("30-20 70000 0 abc"), set())

"""1.11.1, день 14, находки агента: причина ошибки без чужих WARN, подтверждение только для своего источника, CRLF/BOM в конфигах,
мусорный кэш, отчёты о частных и широких сетях только по реально применённым данным, тексты об источниках, кэш из будущего."""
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
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r15", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
SRC = "gist:sngvy/07cee7ac810c9d222fbebddff8c1d1b8/b.txt"
TAB = "\t"
FIFTY = "\n".join(f"198.51.100.{n}" for n in range(50))


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=True, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def fw(name, file):
    path = ROOT / "t" / name / "fw" / file
    return path.read_text(encoding="utf-8") if path.exists() else None


def elements(name, which="sc4"):
    text = fw(name, "fw.nft") or ""
    match = re.search(r"set " + which + r" \{[^}]*?elements = \{ ([^}]*) \}", text, re.S)
    return set(match.group(1).replace(" ", "").split(",")) if match else set()


class ErrorReason(unittest.TestCase):
    """M1: причина ошибки не начинается с предупреждения."""

    def test_extra_error_is_not_hidden_behind_a_warning(self):
        out = run_updater("r15_m1a", TEST_EXTRA="0.0.0.0/0\nfoo")
        self.assertIn("ОШИБКА", out)
        self.assertRegex(out, r"Причина: extra\.txt: «foo»")
        self.assertNotIn("Причина: WARN", out)

    def test_trusted_error_names_the_real_entry(self):
        out = run_updater("r15_m1b", TEST_TRUSTED="2.0.0.0/7\n0.0.0.0/2")
        self.assertRegex(out, r"Причина: [^\n]*0\.0\.0\.0/2[^\n]*слишком широкая")
        self.assertNotIn("Причина: WARN", out)

    def test_warning_still_shown_on_success(self):
        out = run_updater("r15_m1c", TEST_TRUSTED="2.0.0.0/7")
        self.assertIn("очень широкая", out)


class ApprovalPerSourceGrowth(unittest.TestCase):
    """M2: подтверждение снимает проверку размера только у своего источника."""

    def test_other_sources_approval_does_not_unfreeze_the_check(self):
        out = run_updater("r15_m2a", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="203.0.113.1",
                          SCEN_LIST_CONTENT=FIFTY, TEST_WIDE_OK=f"AS61280{TAB}4.0.0.0/6", TEST_OK_NEWER="1")
        self.assertIn("аномальный размер списка censys_v4.txt", out)

    def test_own_approval_unfreezes_the_check(self):
        out = run_updater("r15_m2b", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="203.0.113.1",
                          SCEN_LIST_CONTENT=FIFTY, TEST_WIDE_OK=f"censys_v4.txt{TAB}4.0.0.0/6", TEST_OK_NEWER="1")
        self.assertNotIn("аномальный размер списка censys_v4.txt", out)

    def test_legacy_line_without_source_still_works(self):
        out = run_updater("r15_m2c", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="203.0.113.1",
                          SCEN_LIST_CONTENT=FIFTY, TEST_WIDE_OK="4.0.0.0/6", TEST_OK_NEWER="1")
        self.assertNotIn("аномальный размер списка censys_v4.txt", out)


class WindowsFiles(unittest.TestCase):
    """M3: CRLF и BOM."""

    def test_crlf_in_fw_conf_gets_a_clear_reason(self):
        out = run_updater("r15_m3a", TEST_CONF_APPEND="FOO=1\r")
        self.assertIn("концы строк Windows", out)
        self.assertNotIn("MIN_RU", out)

    def test_crlf_in_presets_is_tolerated(self):
        out = run_updater("r15_m3b", TEST_PRESETS_RAW="skipa\\r\\nclassic\\r\\n")
        self.assertNotIn("неизвестный пресет", out)
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)

    def test_bom_in_presets_is_tolerated(self):
        out = run_updater("r15_m3c", TEST_PRESETS_RAW="\\xef\\xbb\\xbfskipa\\nclassic\\n")
        self.assertNotIn("неизвестный пресет", out)


class CacheLitter(unittest.TestCase):
    """L1: после применения из кэша в кэше нет лишних файлов."""

    def test_list_cache_use_leaves_no_dot_cache_files(self):
        run_updater("r15_l1a", dry=False, SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="198.51.100.9")
        names = sorted(path.name for path in (ROOT / "t" / "r15_l1a" / "fw" / "scanner-cache").iterdir())
        self.assertEqual([name for name in names if name.endswith(".cache")], [])

    def test_asn_cache_use_leaves_no_double_cache(self):
        run_updater("r15_l1b", dry=False, CACHE_ASN="1", SCEN_RIPE="down", SCEN_IPVERSE="down")
        names = [path.name for path in (ROOT / "t" / "r15_l1b" / "fw").iterdir()]
        self.assertEqual([name for name in names if name.endswith(".cache.cache")], [])


class AppendEntries(unittest.TestCase):
    """L2/N3."""

    def test_foreign_encoding_does_not_crash(self):
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "private-ok.txt"
        path.write_bytes("extra.txt\t10.9.0.0/16  # ".encode() + b"\xcf\xf0\xe8\n")
        menu = load_menu()
        menu.append_entries(path, ["extra.txt\t10.8.0.0/16"])
        self.assertIn(b"10.8.0.0/16", path.read_bytes())
        self.assertIn(b"\xcf\xf0\xe8", path.read_bytes())

    def test_directory_gives_a_readable_error(self):
        tmp = Path(tempfile.mkdtemp())
        path = tmp / "private-ok.txt"
        path.mkdir()
        menu = load_menu()
        with self.assertRaises(SystemExit):
            menu.append_entries(path, ["x"])

    def test_host_bits_are_accepted_by_allow_private(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.PRIVATE_OK = tmp / "private-ok.txt"
        with redirect_stdout(io.StringIO()):
            menu.allow_private("10.5.0.1/16", "extra.txt")
        self.assertIn("10.5.0.0/16", menu.PRIVATE_OK.read_text())


class SourceMessages(unittest.TestCase):
    """L3."""

    def test_source_filtered_to_nothing_is_called_rejected(self):
        out = run_updater("r15_l3a", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="198.51.100.9", SCEN_LIST_CONTENT="10.1.0.0/16")
        self.assertIn("после проверки не осталось ни одной сети", out)
        self.assertIn("censys_v4.txt отклонён (причина выше), использую кэш", out)

    def test_oversized_answer_names_the_source_and_is_rejected(self):
        out = run_updater("r15_l3b", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="198.51.100.9",
                          TEST_CONF_APPEND="MAX_LIST_BYTES=1000", SCEN_LIST_CONTENT="\n".join(f"198.51.{n}.0/24" for n in range(100, 200)))
        self.assertRegex(out, r"ответ источника censys_v4\.txt больше предела 1000")
        self.assertIn("censys_v4.txt отклонён (причина выше), использую кэш", out)

    def test_rejected_cache_is_not_called_missing(self):
        out = run_updater("r15_l3c", SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt",
                          TEST_CACHE_CONTENT="11.0.0.0/8\n12.0.0.0/8\n13.0.0.0/8")
        self.assertIn("кэш отклонён (причина выше)", out)

    def test_plain_missing_cache_text_is_kept(self):
        out = run_updater("r15_l3d", SCEN_LISTS="down")
        self.assertIn("недоступен или пуст и кэша нет", out)


class PendingOnlyForUsedData(unittest.TestCase):
    """L4."""

    def test_source_rejected_for_size_leaves_no_pending_entries(self):
        run_updater("r15_l4", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="203.0.113.1",
                    SCEN_LIST_CONTENT=FIFTY + "\n10.1.0.0/16")
        pending = fw("r15_l4", "private-pending.txt")
        self.assertIsNotNone(pending)
        self.assertNotIn(f"censys_v4.txt{TAB}", pending)

    def test_confirmable_net_of_an_answered_source_is_still_recorded(self):
        run_updater("r15_l4b", SCEN_LIST_CONTENT="64.0.0.0/7")
        self.assertIn(f"censys_v4.txt{TAB}64.0.0.0/7", fw("r15_l4b", "wide-pending.txt"))


class FutureCache(unittest.TestCase):
    """L5."""

    def test_cache_dated_in_the_future_is_not_fresh(self):
        out = run_updater("r15_l5", SCEN_LISTS="down", TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_AGE_DAYS="-2")
        self.assertIn("кэш censys_v4.txt старше", out)


class ExtraNotAFile(unittest.TestCase):
    """L7."""

    def test_directory_instead_of_extra_txt_warns(self):
        out = run_updater("r15_l7", TEST_EXTRA_DIR="1")
        self.assertIn("extra.txt не обычный файл", out)


class BlocklistCgnat(unittest.TestCase):
    """L8."""

    def test_cgnat_address_is_not_blocked(self):
        run_updater("r15_l8", dry=False, SCEN_BL_CONTENT="100.64.1.1\n198.51.100.7\n")
        found = elements("r15_l8", "bl4")
        self.assertNotIn("100.64.1.1", found)
        self.assertIn("198.51.100.7", found)


class SshPortsComma(unittest.TestCase):
    """N1."""

    def test_comma_is_named(self):
        out = run_updater("r15_n1", TEST_CONF_APPEND='SSH_PORTS="22,2200"')
        self.assertIn("через пробел, без запятых", out)


class StatusWarn(unittest.TestCase):
    """L9: статус учитывает «есть замечания» после обновления."""

    def test_status_reports_warn(self):
        text = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        self.assertIn('last_warn = result == "success" and last_result() == "warn"', text)
        self.assertIn("прошло с замечаниями", text)


class MenuHoles(unittest.TestCase):
    """N4: меню считает «весь интернет» с теми же дырами, что и обновлялка."""

    def test_holes_are_counted(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.WIDE_PENDING = tmp / "wide-pending.txt"
        menu.WIDE_OK = tmp / "wide-ok.txt"
        src = "b.txt"
        menu.WIDE_OK.write_text("".join(f"{src}\t{n}.0.0.0/2\n" for n in (0, 64, 128)))
        menu.WIDE_PENDING.write_text(f"{src}\t192.0.0.0/3\n{src}\t240.0.0.0/4\n")
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("builtins.input", return_value="да"):
            menu.ask_wide_networks()
        self.assertRegex(out.getvalue(), r"192\.0\.0\.0/3 — источник")
        self.assertNotRegex(out.getvalue(), r"240\.0\.0\.0/4 — источник")

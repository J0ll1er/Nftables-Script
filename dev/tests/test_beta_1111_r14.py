"""1.11.1, день 14: находки C-1…C-20 из прогона агента на узле: частные сети внутри широких, RIPEstat и кэш под теми же фильтрами,
уникальная метка источника, подтверждение без «аномального размера», предел IPv6, сети на весь интернет, служебные мелочи."""
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r14", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
ID = "07cee7ac810c9d222fbebddff8c1d1b8"
SRC = f"gist:sngvy/{ID}/b.txt"
TAB = "\t"


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, dry=False, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def elements(name, which="sc4"):
    text = (ROOT / "t" / name / "fw" / "fw.nft").read_text(encoding="utf-8")
    match = re.search(r"set " + which + r" \{[^}]*?elements = \{ ([^}]*) \}", text, re.S)
    return set(match.group(1).replace(" ", "").split(",")) if match else set()


def fwfile(name, file):
    path = ROOT / "t" / name / "fw" / file
    return path.read_text(encoding="utf-8") if path.exists() else None


class PrivateInsideWide(unittest.TestCase):
    """C-1: сеть, внутри которой лежит частная, не должна блокировать частную часть."""

    def test_supernet_of_private_loses_the_private_part(self):
        out = run_updater("r14_c1a", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="172.0.0.0/8\n192.168.0.0/15")
        found = elements("r14_c1a")
        self.assertNotIn("172.0.0.0/8", found)
        self.assertNotIn("192.168.0.0/15", found)
        self.assertIn("172.0.0.0/12", found)       # до частной 172.16.0.0/12
        self.assertIn("172.32.0.0/11", found)      # после неё
        self.assertIn("192.169.0.0/16", found)     # вторая половина /15
        self.assertNotIn("192.168.0.0/16", found)
        self.assertIn("fw-menu --allow-private", out)
        self.assertIn("172.16.0.0/12", fwfile("r14_c1a", "private-pending.txt"))

    def test_allowed_private_part_keeps_the_whole_supernet(self):
        run_updater("r14_c1b", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="172.0.0.0/8", TEST_PRIVATE_OK=f"{SRC}{TAB}172.16.0.0/12")
        self.assertIn("172.0.0.0/8", elements("r14_c1b"))

    def test_ipv6_supernet_of_ula(self):
        run_updater("r14_c1c", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="fc00::/6", TEST_WIDE_OK=f"{SRC}{TAB}fc00::/6")
        found = elements("r14_c1c", "sc6")
        self.assertNotIn("fc00::/6", found)
        self.assertNotIn("fc00::/7", found)
        self.assertIn("fe00::/7", found)


class AsnAndCacheFilters(unittest.TestCase):
    """C-2/C-3: ответ RIPEstat и кэш проходят те же фильтры, что и обычный список."""

    def test_ripe_answer_private_net_is_skipped(self):
        out = run_updater("r14_c2", SCEN_RIPE_PREFIXES="10.20.0.0/16 203.0.113.0/24")
        self.assertNotIn("10.20.0.0/16", elements("r14_c2"))
        self.assertIn("203.0.113.0/24", elements("r14_c2"))
        self.assertIn("--allow-private 10.20.0.0/16 AS", out)

    def test_ripe_answer_special_ipv6_waits_for_confirmation(self):
        run_updater("r14_c2b", SCEN_RIPE_PREFIXES="2002::/16 203.0.113.0/24")
        self.assertNotIn("2002::/16", elements("r14_c2b", "sc6"))

    def test_cache_with_private_net_is_filtered(self):
        run_updater("r14_c3", SCEN_LISTS="down", TEST_CACHE_NAME="skipa_cidr.txt", TEST_CACHE_CONTENT="10.9.0.0/16\n198.51.100.0/24")
        found = elements("r14_c3")
        self.assertNotIn("10.9.0.0/16", found)
        self.assertIn("198.51.100.0/24", found)

    def test_asn_cache_with_private_net_is_filtered(self):
        run_updater("r14_c3b", SCEN_RIPE="down", SCEN_IPVERSE="down", CACHE_ASN="61280", TEST_ASN_CACHE_TEXT="10.9.0.0/16\\n198.51.100.0/24")
        found = elements("r14_c3b")
        self.assertNotIn("10.9.0.0/16", found)
        self.assertIn("198.51.100.0/24", found)


class SourceLabels(unittest.TestCase):
    """C-4/C-7: разные gist с одним именем файла различаются; метка с + и ~ принимается командой."""

    def test_approval_for_one_gist_does_not_cover_another_with_the_same_file_name(self):
        other = "gist:other/0123456789abcdef0123456789abcdef/b.txt"
        run_updater("r14_c4", TEST_SOURCES=f"{other}", SCEN_LIST_CONTENT="64.0.0.0/7", TEST_WIDE_OK=f"{SRC}{TAB}64.0.0.0/7")
        self.assertNotIn("64.0.0.0/7", elements("r14_c4"))
        self.assertIn(f"{other}{TAB}64.0.0.0/7", fwfile("r14_c4", "wide-pending.txt"))

    def test_allow_private_accepts_plus_and_tilde(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.PRIVATE_OK = tmp / "private-ok.txt"
        menu.UPDATER = "/opt/fw/update-fw.sh"
        with redirect_stdout(io.StringIO()):
            menu.allow_private("10.5.0.0/16", "owner/repo@main/a+b~c.txt")
        self.assertIn("owner/repo@main/a+b~c.txt\t10.5.0.0/16", menu.PRIVATE_OK.read_text())

    def test_allow_private_unmaps_ipv4_mapped_ipv6(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.PRIVATE_OK = tmp / "private-ok.txt"
        menu.UPDATER = "/opt/fw/update-fw.sh"
        with redirect_stdout(io.StringIO()):
            menu.allow_private("::ffff:10.5.0.0/112", "b.txt")
        self.assertIn("10.5.0.0/16", menu.PRIVATE_OK.read_text())


class ApprovalNoFreeze(unittest.TestCase):
    """C-5: после подтверждения сети источник не замораживается «аномальным размером»."""

    def test_confirmed_wide_net_is_not_rejected_by_growth_check(self):
        name = "custom_" + "x" * 8
        out = run_updater("r14_c5", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="64.0.0.0/7\n203.0.113.0/24",
                          TEST_WIDE_OK=f"{SRC}{TAB}64.0.0.0/7",
                          TEST_CACHE_NAME="censys_v4.txt", TEST_CACHE_CONTENT="203.0.113.0/24")
        self.assertNotIn("аномальный размер", out)
        self.assertIn("64.0.0.0/7", elements("r14_c5"))


class Ipv6Limit(unittest.TestCase):
    """C-6: источник с огромным куском IPv6 отклоняется по пределу."""

    def test_huge_ipv6_ranges_are_refused(self):
        lines = "\n".join(f"{n:x}::/16" for n in range(0x2000, 0x2400)) if False else "\n".join(f"2{n:03x}::/16" for n in range(0, 0x400, 1))
        out = run_updater("r14_c6", TEST_SOURCES=SRC, SCEN_LIST_CONTENT=lines, TEST_CONF_APPEND="MIN_PREFIX6=16")
        self.assertNotIn("2000::/16", elements("r14_c6", "sc6"))
        self.assertIn("MAX_SOURCE_V6", out)

    def test_normal_ipv6_still_works(self):
        run_updater("r14_c6b", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="2a02:6b8::/32")
        self.assertIn("2a02:6b8::/32", elements("r14_c6b", "sc6"))


class EntireInternet(unittest.TestCase):
    """C-8/C-9/C-10: сети на весь интернет не останавливают обновление."""

    def test_extra_slash_zero_is_skipped_with_a_line_number(self):
        out = run_updater("r14_c10", TEST_EXTRA="203.0.113.7\n0.0.0.0/0\n198.51.100.0/24")
        self.assertIn("ЕСТЬ ЗАМЕЧАНИЯ", out)
        self.assertRegex(out, r"extra\.txt: запись 2 «0\.0\.0\.0/0»")
        found = elements("r14_c10")
        self.assertIn("198.51.100.0/24", found)
        self.assertIn("203.0.113.7", found)

    def test_extra_mapped_all_is_skipped(self):
        out = run_updater("r14_c10b", TEST_EXTRA="::ffff:0:0/96\n198.51.100.0/24")
        self.assertIn("198.51.100.0/24", elements("r14_c10b"))
        self.assertRegex(out, r"запись 1 «::ffff:0:0/96»")

    def test_confirmed_halves_that_cover_everything_are_skipped_not_fatal(self):
        out = run_updater("r14_c8", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="0.0.0.0/2\n64.0.0.0/2\n128.0.0.0/2\n192.0.0.0/2\n203.0.113.0/24",
                          TEST_WIDE_OK="\n".join(f"{SRC}{TAB}{n}.0.0.0/2" for n in (0, 64, 128, 192)), TEST_CONF_APPEND="MIN_PREFIX4=8")
        self.assertIn("код возврата: 0", out)
        self.assertNotIn("0.0.0.0/0", elements("r14_c8"))
        self.assertIn("закрыли бы весь интернет", out)
        self.assertIn("203.0.113.0/24", elements("r14_c8"))

    def test_ok_file_slash_one_is_ignored_with_a_warning(self):
        out = run_updater("r14_c9", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="128.0.0.0/1\n203.0.113.0/24", TEST_WIDE_OK=f"{SRC}{TAB}128.0.0.0/1")
        self.assertNotIn("128.0.0.0/1", elements("r14_c9"))
        self.assertIn("/0 или /1", out)

    def test_menu_does_not_offer_what_would_cover_everything(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.WIDE_PENDING = tmp / "wide-pending.txt"
        menu.WIDE_OK = tmp / "wide-ok.txt"
        menu.WIDE_OK.write_text("".join(f"{SRC}\t{n}.0.0.0/2\n" for n in (0, 64, 128)))
        menu.WIDE_PENDING.write_text(f"{SRC}\t192.0.0.0/2\n")
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("builtins.input", return_value="да"):
            changed = menu.ask_wide_networks()
        self.assertFalse(changed)
        self.assertIn("закрыли бы весь интернет", out.getvalue())


class SplitAddrsOrder(unittest.TestCase):
    """C-13: слишком широкая запись в trusted — ошибка без WARN «очень широкая»."""

    def test_too_wide_trusted_has_no_warn_line(self):
        out = run_updater("r14_c13", TEST_TRUSTED="0.0.0.0/2")
        self.assertIn("слишком широкая", out)
        self.assertNotIn("очень широкая", out)


class RejectedText(unittest.TestCase):
    """C-11/C-12: тексты ошибок называют причину и файл."""

    def test_extra_size_error_names_extra(self):
        lines = "\n".join(f"{n}.0.0.0/8" for n in range(20, 60))
        out = run_updater("r14_c11", TEST_EXTRA=lines, TEST_CONF_APPEND="MIN_PREFIX4=8")
        self.assertIn("extra.txt некорректен", out)

    def test_rejected_source_is_not_called_unavailable(self):
        lines = "\n".join(f"{n}.0.0.0/8" for n in range(20, 60))
        out = run_updater("r14_c12", TEST_SOURCES=SRC, SCEN_LIST_CONTENT=lines)
        self.assertIn("отклонён (причина выше)", out)


class InterruptAndTemp(unittest.TestCase):
    """C-14/C-16/C-20."""

    def update_text(self):
        return (ROOT / "build" / "update-fw.sh").read_text(encoding="utf-8")

    def trap_lines(self):
        return [line for line in self.update_text().splitlines() if re.match(r"trap .* (INT|TERM)$", line)]

    def run_with_signal(self, signal_name, applied):
        script = ("note() { echo \"NOTE:$1\"; }\non_exit() { echo ONEXIT; }\ntrap on_exit EXIT\n" + f"APPLIED={applied}\n"
                  + "\n".join(self.trap_lines()) + f"\nkill -{signal_name} $$\nsleep 1\necho DONE\n")
        return subprocess.run(["bash", "-c", script], text=True, capture_output=True)

    def test_interrupt_after_apply_says_rules_are_applied(self):
        result = self.run_with_signal("INT", 1)
        self.assertIn("правила уже применены", result.stdout)
        self.assertNotIn("правила уже применены", self.run_with_signal("INT", 0).stdout)

    def test_sigterm_message_says_interrupted(self):
        result = self.run_with_signal("TERM", 0)
        self.assertIn("прервано", result.stdout)
        self.assertEqual(result.returncode, 143)

    def test_on_exit_removes_staged_files(self):
        text = self.update_text()
        body = text[text.index("on_exit() {"):text.index("trap on_exit EXIT")]
        self.assertIn("staged_cache", body)
        self.assertIn("staged_rules", body)

    def test_python_inserts_keep_ignored_sigint(self):
        code = ("import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)\n"
                "print(signal.getsignal(signal.SIGINT) is signal.SIG_IGN)\n")
        result = subprocess.run(["bash", "-c", "trap '' INT; python3 -I -c \"$0\"", code], text=True, capture_output=True)
        self.assertEqual(result.stdout.strip(), "True")
        self.assertNotIn("signal.signal(signal.SIGINT, signal.SIG_DFL)\n", self.update_text().replace("signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)", ""))

    def test_old_staged_files_are_removed(self):
        run_updater("r14_c14", dry=False)
        base = ROOT / "t" / "r14_c14" / "fw"
        self.assertEqual(list((base / "scanner-cache").glob(".new.*")), [])


class MenuSmall(unittest.TestCase):
    """C-15/C-17/C-19."""

    def test_rollback_snapshot_keeps_last_result(self):
        text = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        self.assertIn('"last-result"', text)
        self.assertIn('state / "last-result"', text)

    def test_append_entries_is_serialized(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        path = tmp / "wide-ok.txt"
        threads = [threading.Thread(target=menu.append_entries, args=(path, [f"198.51.100.{n}"])) for n in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(path.read_text().split()), 20)

    def test_local_rollback_list_shows_a_build_id(self):
        text = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        self.assertIn("сборка", text)

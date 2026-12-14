"""1.11.1, день 13: остальное из прогона агента (F4–F6, F8–F15): подтверждение широких сетей по источнику, частные сети с командой,
особые префиксы IPv6, предел ширины источника, SSH_PORTS с нулём, Ctrl+C, служебные адреса в trusted, откат с gist."""
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import signal
import subprocess
import tempfile
import time
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r13", str(ROOT / "build" / "fw-menu"))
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


class WideApprovalPerSource(unittest.TestCase):
    """F15: подтверждение широкой сети привязано к источнику; старая запись без источника действует для всех."""

    def test_pair_for_the_same_source_is_applied(self):
        run_updater("r13_pair1", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="64.0.0.0/7", TEST_WIDE_OK=f"{SRC}{TAB}64.0.0.0/7  # ok")
        self.assertIn("64.0.0.0/7", elements("r13_pair1"))

    def test_pair_for_another_source_is_not_applied(self):
        run_updater("r13_pair2", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="64.0.0.0/7", TEST_WIDE_OK=f"other.txt{TAB}64.0.0.0/7  # ok")
        self.assertNotIn("64.0.0.0/7", elements("r13_pair2"))
        self.assertIn("64.0.0.0/7", fwfile("r13_pair2", "wide-pending.txt"))

    def test_legacy_line_without_source_works_for_every_source(self):
        run_updater("r13_pair3", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="64.0.0.0/7", TEST_WIDE_OK="64.0.0.0/7  # старая запись")
        self.assertIn("64.0.0.0/7", elements("r13_pair3"))

    def test_confirmed_wide_net_does_not_hit_the_source_size_limit(self):
        out = run_updater("r13_pair4", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="64.0.0.0/6", TEST_WIDE_OK="64.0.0.0/6  # старая запись", TEST_CONF_APPEND="MIN_PREFIX4=8")
        self.assertNotIn("MAX_SOURCE_V4", out)
        self.assertIn("64.0.0.0/6", elements("r13_pair4"))


class MenuWide(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.menu = load_menu()
        self.menu.WIDE_PENDING = self.tmp / "wide-pending.txt"
        self.menu.WIDE_OK = self.tmp / "wide-ok.txt"

    def ask(self, pending, answer="да"):
        self.menu.WIDE_PENDING.write_text(pending)
        out = io.StringIO()
        with redirect_stdout(out), mock.patch("builtins.input", return_value=answer):
            changed = self.menu.ask_wide_networks()
        return changed, out.getvalue()

    def test_confirmation_is_saved_with_the_source(self):
        changed, _ = self.ask(f"{SRC}{TAB}64.0.0.0/7\n")
        self.assertTrue(changed)
        self.assertIn(f"{SRC}{TAB}64.0.0.0/7", self.menu.WIDE_OK.read_text())

    def test_same_net_from_another_source_is_asked_again(self):
        self.menu.WIDE_OK.write_text(f"a.txt{TAB}64.0.0.0/7  # ok\n")
        changed, out = self.ask(f"{SRC}{TAB}64.0.0.0/7\n")
        self.assertTrue(changed)
        self.assertIn("b.txt", out)

    def test_whole_internet_is_never_offered(self):
        changed, out = self.ask(f"{SRC}{TAB}0.0.0.0/0\nb.txt{TAB}128.0.0.0/1\n")
        self.assertFalse(changed)
        self.assertIn("не подтверждаются", out)
        self.assertFalse(self.menu.WIDE_OK.exists())


class PrivateNets(unittest.TestCase):
    """F9: частные сети из списков не блокируются, пока их не разрешат; об этом говорит WARN с готовой командой."""

    def test_private_net_is_skipped_with_a_command(self):
        out = run_updater("r13_priv1", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="10.5.0.0/16\n203.0.113.0/24")
        self.assertNotIn("10.5.0.0/16", elements("r13_priv1"))
        self.assertIn("203.0.113.0/24", elements("r13_priv1"))
        self.assertRegex(out, r"fw-menu --allow-private 10\.5\.0\.0/16 \S+\.(txt|list)")
        self.assertIn("ЕСТЬ ЗАМЕЧАНИЯ", out)
        self.assertIn("10.5.0.0/16", fwfile("r13_priv1", "private-pending.txt"))

    def test_allowed_private_net_is_applied(self):
        out = run_updater("r13_priv2", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="10.5.0.0/16", TEST_PRIVATE_OK=f"{SRC}{TAB}10.5.0.0/16  # ok")
        self.assertIn("10.5.0.0/16", elements("r13_priv2"))

    def test_private_ipv6_is_skipped(self):
        run_updater("r13_priv3", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="fd00:1234::/32")
        self.assertNotIn("fd00:1234::/32", elements("r13_priv3", "sc6"))

    def test_private_net_from_extra_names_extra(self):
        out = run_updater("r13_priv4", TEST_EXTRA="192.168.77.0/24")
        self.assertNotIn("192.168.77.0/24", elements("r13_priv4"))
        self.assertIn("fw-menu --allow-private 192.168.77.0/24 extra.txt", out)

    def test_allow_private_command_writes_the_pair(self):
        tmp = Path(tempfile.mkdtemp())
        menu = load_menu()
        menu.PRIVATE_OK = tmp / "private-ok.txt"
        menu.UPDATER = "/opt/fw/update-fw.sh"
        with redirect_stdout(io.StringIO()):
            menu.allow_private("10.5.0.0/16", "b.txt")
        self.assertIn(f"b.txt{TAB}10.5.0.0/16", menu.PRIVATE_OK.read_text())
        with redirect_stdout(io.StringIO()), self.assertRaises(SystemExit):
            menu.allow_private("203.0.113.0/24", "b.txt")

    def test_unknown_argument_form_still_refused(self):
        result = subprocess.run(["python3", "-I", str(ROOT / "build" / "fw-menu"), "--allow-private", "x"], text=True,
                                capture_output=True, stdin=subprocess.DEVNULL)
        self.assertEqual(result.returncode, 2)


class SpecialPrefixes(unittest.TestCase):
    def test_6to4_teredo_nat64_wait_for_confirmation(self):
        for index, net in enumerate(("2002::/16", "2001::/32", "64:ff9b::/96")):
            run_updater(f"r13_sp{index}", TEST_SOURCES=SRC, SCEN_LIST_CONTENT=net)
            self.assertNotIn(net, elements(f"r13_sp{index}", "sc6"))
            self.assertIn(net, fwfile(f"r13_sp{index}", "wide-pending.txt"))

    def test_ordinary_ipv6_still_works(self):
        run_updater("r13_sp9", TEST_SOURCES=SRC, SCEN_LIST_CONTENT="2a02:6b8::/32")
        self.assertIn("2a02:6b8::/32", elements("r13_sp9", "sc6"))


class SourceSizeLimit(unittest.TestCase):
    def test_many_slash8_in_one_source_are_refused(self):
        lines = "\n".join(f"{n}.0.0.0/8" for n in range(20, 60))
        out = run_updater("r13_size1", TEST_SOURCES=SRC, SCEN_LIST_CONTENT=lines)
        self.assertNotIn("20.0.0.0/8", elements("r13_size1"))
        self.assertIn("MAX_SOURCE_V4", out)

    def test_normal_list_is_fine(self):
        out = run_updater("r13_size2")
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)


class SshPorts(unittest.TestCase):
    def test_leading_zero_is_refused(self):
        out = run_updater("r13_ssh1", dry=True, TEST_CONF_APPEND='SSH_PORTS="0022"')
        self.assertIn("без нуля в начале", out)

    def test_plain_ports_are_fine(self):
        out = run_updater("r13_ssh2", dry=True, TEST_CONF_APPEND='SSH_PORTS="22 2222"')
        self.assertNotIn("SSH_PORTS:", out)


class TrustedChecks(unittest.TestCase):
    def test_special_addresses_are_refused(self):
        for index, value in enumerate(("0.0.0.0", "255.255.255.255", "127.0.0.1", "::1")):
            out = run_updater(f"r13_tr{index}", dry=True, TEST_TRUSTED=value)
            self.assertIn("служебный адрес", out, value)

    def test_wide_trusted_gives_a_warning(self):
        out = run_updater("r13_tr9", dry=True, TEST_TRUSTED="64.0.0.0/8")
        self.assertIn("очень широкая", out)

    def test_invisible_char_is_shown(self):
        out = run_updater("r13_vis", dry=True, TEST_EXTRA="198.51.100.7​")
        self.assertIn("\\u200b", out)

    def test_two_records_in_one_line_are_named(self):
        out = run_updater("r13_two", dry=True, TEST_EXTRA="1.2.3.4 5.6.7.8")
        self.assertIn("несколько записей", out)


class OverlapInfo(unittest.TestCase):
    """F11: пересечение со списком сканеров остаётся INFO (так задумано), но называет примеры; соседи trusted не страдают."""

    def test_info_names_an_example(self):
        out = run_updater("r13_ov", TEST_TRUSTED="203.0.113.5", TEST_EXTRA="203.0.113.0/24")
        self.assertIn("INFO: из списков сканеров удалено или обрезано сетей", out)
        self.assertIn("(например 203.0.113.0/24)", out)
        self.assertIn("ВСЁ В ПОРЯДКЕ", out)

    def test_neighbour_in_same_24_is_kept(self):
        run_updater("r13_ov2", TEST_TRUSTED="203.0.113.5", TEST_EXTRA="203.0.113.64/26")
        self.assertIn("203.0.113.64/26", elements("r13_ov2"))


class CtrlC(unittest.TestCase):
    def trap_lines(self):
        text = (ROOT / "build" / "update-fw.sh").read_text(encoding="utf-8")
        return [line for line in text.splitlines() if re.match(r"trap .* (INT|TERM)$", line)]

    def run_with_signal(self, signal_name):
        # те же строки trap из update-fw.sh, в голой оболочке: сигнал себе, затем «работа», которая не должна дойти до конца
        script = ("note() { echo \"NOTE:$1\"; }\non_exit() { echo ONEXIT; }\ntrap on_exit EXIT\n"
                  + "\n".join(self.trap_lines()) + f"\nkill -{signal_name} $$\nsleep 1\necho DONE\n")
        return subprocess.run(["bash", "-c", script], text=True, capture_output=True)

    def test_sigint_stops_with_130_and_a_message(self):
        result = self.run_with_signal("INT")
        self.assertEqual(result.returncode, 130)
        self.assertIn("обновление прервано", result.stdout)
        self.assertIn("ONEXIT", result.stdout)
        self.assertNotIn("DONE", result.stdout)

    def test_sigterm_stops_with_143_and_cleans_up(self):
        result = self.run_with_signal("TERM")
        self.assertEqual(result.returncode, 143)
        self.assertIn("ONEXIT", result.stdout)
        self.assertNotIn("DONE", result.stdout)


class TempFiles(unittest.TestCase):
    def test_stale_temp_dirs_are_removed_and_fresh_ones_stay(self):
        tmp = Path(tempfile.mkdtemp())
        old, fresh = tmp / "fw-update.OLD00000", tmp / "fw-update.NEW00000"
        old.mkdir(); fresh.mkdir()
        past = time.time() - 3 * 86400
        os.utime(old, (past, past))
        run_updater("r13_tmp", dry=True, TMPDIR=str(tmp))
        self.assertFalse(old.exists())
        self.assertTrue(fresh.exists())


class RollbackGistRegex(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.menu = load_menu()
        self.menu.SOURCES = self.tmp / "sources.txt"
        self.menu.BACKUP_ROOT = self.tmp / "backups"

    def backup(self, spec):
        path = self.menu.BACKUP_ROOT / "upgrade.t"
        path.mkdir(parents=True)
        (path / "update-fw.sh").write_text(f"GIST_SPEC='{spec}'\n")
        (path / "fw-menu").write_text('FW_VERSION = "1.11.1"\n')
        return path

    def test_copy_with_narrow_regex_refuses_short_id(self):
        self.menu.SOURCES.write_text("gist:sngvy/1234567/x.txt\n")
        out = io.StringIO()
        with redirect_stdout(out), mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", side_effect=AssertionError("вопроса быть не должно")):
            self.backup("^gist:[A-Za-z0-9-]+/[0-9a-f]{20,40}/[A-Za-z0-9._-]+$")
            self.menu.rollback_local()
        self.assertIn("копия от", out.getvalue())
        self.assertIn("gist:sngvy/1234567/x.txt", out.getvalue())

    def test_copy_with_narrow_regex_accepts_long_id(self):
        self.menu.SOURCES.write_text(f"gist:sngvy/{ID}/x.txt\n")
        self.backup("^gist:[A-Za-z0-9-]+/[0-9a-f]{20,40}/[A-Za-z0-9._-]+$")
        with redirect_stdout(io.StringIO()), mock.patch.object(self.menu, "choose_number", return_value=0), \
                mock.patch("builtins.input", return_value="нет") as ask:
            self.menu.rollback_local()
        ask.assert_called_once()


if __name__ == "__main__":
    unittest.main()

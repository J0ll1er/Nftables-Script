"""1.11.1, раунд 4: находки прогона в WSL (BOM, конфиги, подтверждение, зачистка ключей и т. д.)."""
import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import re
import shutil
import subprocess
import tempfile
import termios
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r4", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
BOM = "﻿"


def load_menu():
    menu = importlib.util.module_from_spec(SPEC)
    LOADER.exec_module(menu)
    return menu


def run_updater(name, cwd=None, **env):
    result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), name, "--dry"], cwd=cwd or ROOT,
                            env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


class BomInLists(unittest.TestCase):
    """Н11: UTF-8 BOM из Блокнота Windows не должен останавливать обновление."""

    def test_bom_in_trusted_is_ignored(self):
        text = run_updater("r4_bom_trusted", TEST_TRUSTED=BOM + "9.9.9.9")
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)
        self.assertIn("trusted: 2", text)

    def test_bom_in_extra_is_ignored(self):
        text = run_updater("r4_bom_extra", TEST_EXTRA=BOM + "198.51.100.0/24")
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)

    def test_bom_in_asn_is_ignored(self):
        text = run_updater("r4_bom_asn", TEST_ASN_TEXT=BOM + "AS61280\nAS34500")
        self.assertNotIn("некорректная запись в asn.txt", text)
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)

    def test_junk_in_trusted_still_stops_the_update_safely(self):
        text = run_updater("r4_junk_trusted", TEST_TRUSTED="hello world")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("правила не тронуты", text)

    def test_menu_reads_a_trusted_file_that_starts_with_a_bom(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / "trusted.txt").write_bytes(b"\xef\xbb\xbf198.51.100.7 # \xd0\xb4\xd0\xbe\xd0\xbc\n203.0.113.5\n")
            menu.DIRECTORY = directory
            menu.TRUSTED = directory / "trusted.txt"
            self.assertEqual({str(item) for item in menu.trusted_networks()}, {"198.51.100.7/32", "203.0.113.5/32"})
            self.assertEqual([record["value"] for record in menu.trusted_records()][:2], ["198.51.100.7", "203.0.113.5"])


class ConfigSyntax(unittest.TestCase):
    """Н13: ошибка в fw.conf даёт красный итог, а не зелёный."""

    def test_unclosed_quote_is_an_error(self):
        text = run_updater("r4_conf_quote", TEST_CONF_APPEND='GEO_PORTS="443')
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("синтаксическая ошибка в fw.conf", text)
        self.assertNotIn("ВСЁ В ПОРЯДКЕ", text)

    def test_config_ending_with_a_false_condition_is_fine(self):
        text = run_updater("r4_conf_false", TEST_CONF_APPEND='[ -f /нет/такого/файла ] && MIN_RU=1')
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)


class BusyApplyIsNotAnError(unittest.TestCase):
    """Н3: таймерный запуск, пока меню ждёт «да», не должен оставлять last-result=error."""

    def block(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        start = text.index("# Таймерный запуск не меняет правила")
        end = text.index("fi\nfi\n", start) + len("fi\nfi\n")
        return text[start:end]

    def run_block(self, bl_only):
        if not shutil.which("flock"):
            self.skipTest("нет flock")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            script = ('PENDING=0; DRY=0; BL_ONLY=%d; DIR="$1"; RESULT_SET=0\n'
                      'note() { echo "$1"; }\nfail_keep() { echo "FAIL: $1"; RESULT_SET=1; exit 1; }\n'
                      'paint() { echo "$2"; }\n' % bl_only + self.block() + 'echo "DONE busy=${BL_LOCK_BUSY:-} set=$RESULT_SET"\n')
            holder = subprocess.Popen(["flock", "-x", str(directory / ".apply.lock"), "sleep", "5"])
            try:
                deadline = 50
                while not (directory / ".apply.lock").exists() and deadline:
                    subprocess.run(["sleep", "0.1"])
                    deadline -= 1
                return subprocess.run(["bash", "-c", script, "x", str(directory)], capture_output=True, text=True, timeout=20)
            finally:
                holder.kill()
                holder.wait()

    def test_timer_run_is_skipped_without_recording_an_error(self):
        result = self.run_block(0)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        output = result.stdout + result.stderr
        self.assertIn("ПРОПУЩЕНО", output)
        self.assertNotIn("FAIL", output)
        self.assertNotIn("ОШИБКА", output)

    def test_exit_handler_leaves_last_result_alone_after_the_skip(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = (ROOT / "build" / "update-fw.sh").read_text()
            match = re.search(r"^on_exit\(\) \{.*?^\}\n", text, re.S | re.M)
            script = ('DIR="$1"; DRY=0; MODE=timer; TMP=; WARN_LOG=/dev/null; RESULT_SET=1\nlogline() { :; }\n'
                      'echo ok > "$DIR/last-result"\n' + match.group() + 'trap on_exit EXIT\nexit 1\n')
            subprocess.run(["bash", "-c", script, "x", tmp])
            self.assertEqual((Path(tmp) / "last-result").read_text().strip(), "ok")

    def test_blocklist_chain_is_not_interrupted(self):
        result = self.run_block(1)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("busy=1", result.stdout)


class PrefilledAnswer(unittest.TestCase):
    """Н1: «да», набранное до вопроса, подтверждением не считается."""

    def ask(self, typed_before, typed_after=None):
        menu = load_menu()
        master, slave = pty.openpty()
        attrs = termios.tcgetattr(slave)
        attrs[3] |= termios.ICANON | termios.ECHO
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        reader = os.fdopen(slave, "rb", buffering=0)
        self.addCleanup(reader.close)
        self.addCleanup(os.close, master)
        os.write(master, typed_before)
        with mock.patch.object(menu.sys, "stdin", reader), contextlib.redirect_stdout(io.StringIO()):
            if typed_after is not None:
                import threading
                threading.Timer(0.3, os.write, (master, typed_after)).start()
            return menu.ask_yes_within("Правила работают? ", "ещё раз: ", 1.5)

    def test_answer_typed_ahead_does_not_confirm(self):
        self.assertFalse(self.ask("да\n".encode()))

    def test_answer_typed_after_the_question_confirms(self):
        self.assertTrue(self.ask(b"", "да\n".encode()))

    def test_pipe_input_still_works(self):
        menu = load_menu()
        read_end, write_end = os.pipe()
        os.write(write_end, "да\n".encode())
        os.close(write_end)
        reader = os.fdopen(read_end, "rb", buffering=0)
        self.addCleanup(reader.close)
        with mock.patch.object(menu.sys, "stdin", reader), contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(menu.ask_yes_within("? ", "? ", 2))


@unittest.skipIf(os.geteuid() != 0, "нужен root: проверка идёт от имени пользователя")
class WipeOnlyOwnKeys(unittest.TestCase):
    """Н8: повреждённый ssh-keys.json не должен приводить к удалению чужих файлов."""
    NOBODY = 65534

    def setUp(self):
        import pwd
        self.menu = load_menu()
        self.tmp = Path(tempfile.mkdtemp())
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        (self.home / ".fw-key").mkdir(parents=True)
        os.chown(self.home, self.NOBODY, self.NOBODY)
        os.chown(self.home / ".fw-key", self.NOBODY, self.NOBODY)
        real = pwd.getpwnam
        pwd.getpwnam = lambda name: (pwd.struct_passwd(("fwtest", "x", self.NOBODY, self.NOBODY, "", str(self.home), "/bin/sh"))
                                    if name == "fwtest" else real(name))
        self.addCleanup(setattr, pwd, "getpwnam", real)

    def test_foreign_path_is_left_alone(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("IMPORTANT DATA\n")
        other = self.tmp / "srv"
        other.mkdir()
        (other / "data.txt").write_text("x\n")
        for item in ({"user": "root", "file": str(victim)}, {"user": "fwtest", "file": str(other / "data.txt")},
                     {"user": "fwtest", "file": str(self.home / "important.txt")},
                     {"user": "fwtest", "file": str(self.home / ".fw-key" / "other-name.pem")}):
            self.menu.wipe_ssh_private(item)
        self.assertEqual(victim.read_text(), "IMPORTANT DATA\n")
        self.assertEqual((other / "data.txt").read_text(), "x\n")
        self.assertTrue(other.is_dir())

    def test_own_key_is_still_wiped(self):
        key = self.home / ".fw-key" / "fw-key-20261207-1930.pem"
        key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
        os.chown(key, self.NOBODY, self.NOBODY)
        self.menu.wipe_ssh_private({"user": "fwtest", "file": str(key)})
        self.assertFalse(key.exists())

    def test_hardlink_to_a_foreign_file_is_not_overwritten(self):
        victim = self.tmp / "victim.txt"
        victim.write_text("IMPORTANT DATA\n")
        os.chmod(victim, 0o666)
        link = self.home / ".fw-key" / "fw-key-20261211-2300.pem"
        os.link(victim, link)
        self.menu.wipe_ssh_private({"user": "fwtest", "file": str(link)})
        self.assertEqual(victim.read_text(), "IMPORTANT DATA\n")
        self.assertFalse(link.exists())


class UpdaterEnvironment(unittest.TestCase):
    """Обновлялка не берёт PYTHONPATH из окружения меню."""

    def test_python_variables_are_dropped(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        head = text.splitlines()[:5]
        self.assertIn("unset PYTHONPATH PYTHONHOME PYTHONSTARTUP PYTHONUSERBASE PYTHONINSPECT", "\n".join(head))

    def test_planted_module_does_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            evil = Path(tmp) / "evil"
            evil.mkdir()
            marker = Path(tmp) / "marker"
            (evil / "ipaddress.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise ImportError\n")
            out = run_updater("r4_pythonpath", PYTHONPATH=str(evil))
            self.assertFalse(marker.exists(), out[-400:])


class UpdaterArguments(unittest.TestCase):
    def test_unknown_argument_is_refused_before_anything_runs(self):
        result = subprocess.run(["bash", str(ROOT / "build" / "update-fw.sh"), "--check"], text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("Неизвестный аргумент: --check", result.stderr)

    def test_known_arguments_are_listed(self):
        head = (ROOT / "build" / "update-fw.sh").read_text()[:900]
        for argument in ("--dry", "--blocklist", "--blocklist-cache", "--watchdog"):
            self.assertIn(argument, head)


class EarlyUnitOrder(unittest.TestCase):
    def test_loaded_table_check_comes_before_the_snapshot_message(self):
        text = (ROOT.parent / "fw-install.sh").read_text()
        start = text.index("ExecStart=-/bin/sh -c 'systemctl is-enabled --quiet fw-update.timer")
        line = text[start:text.index("\n", start)]
        self.assertLess(line.index("nft list chain inet fw input"), line.index("грузится прошлый подтверждённый снимок"))
        self.assertEqual(line.count("nft list chain inet fw input"), 1)


class DayFourFindings(unittest.TestCase):
    def test_module_in_the_current_directory_does_not_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            evil = Path(tmp) / "evil"
            evil.mkdir()
            marker = Path(tmp) / "marker"
            (evil / "ipaddress.py").write_text(f"open({str(marker)!r}, 'w').write('x')\nraise ImportError\n")
            out = run_updater("r4_cwd_module", cwd=evil)
            self.assertFalse(marker.exists(), out[-400:])
            self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", out)

    def test_every_python_call_in_the_updater_is_isolated(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        self.assertNotIn("python3 - ", text)
        self.assertEqual(text.count("python3 -I - "), 15)

    FORGED = "sshd[1]: Accepted publickey for root from 203.0.113.9 port 22 ssh2: ED25519 SHA256:FAKEFAKE\n"

    def run_log(self, returncode, stdout, raises=None):
        menu = load_menu()
        seen = []

        def fake_run(command, *args, **kwargs):
            seen.append(command)
            if raises:
                raise raises
            return mock.Mock(returncode=returncode, stdout=stdout)
        with mock.patch("subprocess.run", fake_run), mock.patch("pathlib.Path.read_text", return_value=self.FORGED):
            return menu.ssh_login_log(0), seen

    def test_login_journal_is_read_only_from_root(self):
        text, seen = self.run_log(0, "line")
        self.assertEqual(text, "line")
        self.assertIn("_UID=0", seen[0])
        self.assertIn("sshd", seen[0])

    def test_empty_journal_does_not_fall_back_to_a_writable_log_file(self):
        text, _ = self.run_log(0, "")
        self.assertEqual(text, "")
        self.assertNotIn("FAKEFAKE", text)

    def test_file_log_is_used_only_when_journald_is_unavailable(self):
        self.assertIn("FAKEFAKE", self.run_log(1, "")[0])
        self.assertIn("FAKEFAKE", self.run_log(0, "", raises=FileNotFoundError())[0])


class QuietCtrlC(unittest.TestCase):
    LINE = "import signal; signal.getsignal(signal.SIGINT) is signal.SIG_IGN or signal.signal(signal.SIGINT, signal.SIG_DFL)"

    def test_every_embedded_python_script_starts_with_the_quiet_exit(self):
        lines = (ROOT / "build" / "update-fw.sh").read_text().split("\n")
        starts = [number for number, line in enumerate(lines) if "python3 -I - " in line and "<<'" in line]
        self.assertEqual(len(starts), 15)
        for number in starts:
            self.assertEqual(lines[number + 1], self.LINE, lines[number])

    def test_ctrl_c_in_such_a_script_prints_no_traceback(self):
        import signal
        import time
        code = self.LINE + "\nimport time\nprint('ready', flush=True)\ntime.sleep(10)\n"
        process = subprocess.Popen(["python3", "-I", "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True)
        process.stdin.write(code)
        process.stdin.close()
        self.assertEqual(process.stdout.readline().strip(), "ready")
        process.send_signal(signal.SIGINT)
        error = process.stderr.read()
        process.wait(timeout=5)
        self.assertEqual(error, "")
        self.assertEqual(process.returncode, -signal.SIGINT)


class CtrlCDuringApply(unittest.TestCase):
    """Н5: Ctrl+C на вопросе подтверждения — отмена с откатом, а не «ошибка» с пустым текстом."""
    TOKEN = "e" * 32

    def setUp(self):
        self.menu = load_menu()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.menu.DIRECTORY = self.dir
        (self.dir / "fw.nft").write_text("OLD\n")
        (self.dir / "geo.count").write_text("1\n")
        (self.dir / "fw.conf").write_text('GEO_PORTS="443"\nHOOK="input"\n')
        menu = self.menu
        menu.quiet = lambda *command: True
        menu.command_output = lambda *command: "table inet fw { }\n"
        menu.ssh_client = lambda: None
        menu.warn_reverse_proxy = lambda: None
        menu.ask_wide_networks = lambda: False
        menu.confirm_timeout = lambda: 5
        menu.ask_prerouting_hook = lambda: False
        self.calls = []

    def apply_and_interrupt(self):
        def run(command, *args, **kwargs):
            self.calls.append([str(item) for item in command])
            return mock.Mock(returncode=0, stdout="")

        def interrupted(timeout):
            raise KeyboardInterrupt
        self.menu.ask_confirmation = interrupted
        out = io.StringIO()
        with mock.patch("builtins.input", return_value="да"), mock.patch("subprocess.run", run), contextlib.redirect_stdout(out):
            self.menu.apply_rules()
        return out.getvalue()

    def test_interrupt_is_a_cancel_with_a_readable_message(self):
        text = self.apply_and_interrupt()
        self.assertIn("\nПрименение прервано (Ctrl+C)", text)
        self.assertIn("ИТОГ: ОТМЕНЕНО", text)
        self.assertNotIn("Ошибка применения: .", text)
        self.assertNotIn("ИТОГ: ОШИБКА", text)

    def test_stopping_timers_is_quiet(self):
        self.apply_and_interrupt()
        stops = [call for call in self.calls if call[:2] == ["systemctl", "stop"]]
        self.assertTrue(stops)


class TerminalSafetyAgain(unittest.TestCase):
    ESC = "\x1b[2J\x07"

    def test_corrupted_key_fields_are_cleaned_for_the_screen(self):
        menu = load_menu()
        item = menu.clean_ssh_item({"comment": self.ESC + "evil", "fingerprint": "SHA256:" + self.ESC + "x",
                                    "file": "/root/.fw-key/fw-key-1.pem", "pub": "ssh-ed25519 AAAA c", "id": "1"})
        self.assertNotIn("\x1b", item["comment"] + item["fingerprint"])
        self.assertNotIn("\x07", item["comment"] + item["fingerprint"])
        self.assertEqual(item["file"], "/root/.fw-key/fw-key-1.pem")
        self.assertEqual(item["pub"], "ssh-ed25519 AAAA c")


class SmallThings(unittest.TestCase):
    def test_junk_in_trusted_names_the_file(self):
        text = run_updater("r4_junk_named", TEST_TRUSTED="hello world")
        self.assertIn("trusted.txt и trusted.local.txt", text)
        self.assertIn("helloworld", text)

    def test_removing_rules_also_stops_the_blocklist_timer(self):
        menu = load_menu()
        body = (ROOT / "build" / "fw-menu").read_text()
        start = body.index("def _remove_rules_locked")
        self.assertIn('"fw-rollback-*.timer", "fw-blocklist-*.timer"', body[start:start + 3500])

    def test_restore_script_starts_the_watchdog(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            script = menu.write_uninstall_restore(Path(tmp), [], False, ["fw-update.timer", "fw-watchdog.timer"], False)
            self.assertIn("systemctl start fw-watchdog.timer", script.read_text())
            script = menu.write_uninstall_restore(Path(tmp), [], False, ["fw-update.timer"], False)
            self.assertNotIn("fw-watchdog.timer", script.read_text())

    def installer(self):
        return (ROOT.parent / "fw-install.sh").read_text()

    def test_installer_unmaps_the_admin_address(self):
        text = self.installer()
        start = text.index("\ndef valid(value):") + 1
        namespace = {}
        exec("import ipaddress\n" + text[start:text.index("\nconnection = ", start)], namespace)
        self.assertEqual(namespace["valid"]("::ffff:198.51.100.20"), "198.51.100.20")
        self.assertEqual(namespace["valid"]("[2001:db8::1]"), "2001:db8::1")
        self.assertEqual(namespace["valid"]("203.0.113.5"), "203.0.113.5")
        self.assertEqual(namespace["valid"]("мусор"), "")

    def test_installer_accepts_capitalised_answers(self):
        text = self.installer()
        self.assertIn("да|Да|ДА|yes|Yes|YES|y|Y|1) lan_default=$lan_candidate", text)
        self.assertIn("да|Да|ДА|yes|Yes|YES|y|Y|1) blocklist_ssh=да", text)
        self.assertNotIn('[ "$enable_lan" = да ]', text)


class RollbackKeepsYourEdits(unittest.TestCase):
    """Н2: откат возвращает подтверждённые настройки, но перезаписанные ручные правки не теряются."""

    def setUp(self):
        self.menu = load_menu()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name) / "fw"
        self.dir.mkdir()
        self.menu.DIRECTORY = self.dir
        self.menu.SCHEDULE_FILE = Path(self.tmp.name) / "schedule.conf"
        self.saved = Path(self.tmp.name) / "saved"
        self.saved.mkdir()
        (self.saved / ".complete").write_text("1\n")

    def test_changed_and_deleted_files_are_copied_before_the_rollback(self):
        (self.saved / "trusted.txt").write_text("1.1.1.1\n")
        (self.dir / "trusted.txt").write_text("1.1.1.1\n2.2.2.2  # моя правка\n")
        (self.dir / "extra.txt").write_text("3.3.3.3\n")  # в подтверждённой копии такого файла не было
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            changed = self.menu.restore_settings(self.saved)
        self.assertEqual((self.dir / "trusted.txt").read_text(), "1.1.1.1\n")
        self.assertFalse((self.dir / "extra.txt").exists())
        self.assertTrue(changed)
        copies = list(self.dir.glob(".rolled-back-*"))
        self.assertEqual(len(copies), 1)
        self.assertIn("2.2.2.2", (copies[0] / "trusted.txt").read_text())
        self.assertEqual((copies[0] / "extra.txt").read_text(), "3.3.3.3\n")
        self.assertIn(str(copies[0]), out.getvalue())

    def test_nothing_changed_nothing_copied(self):
        (self.saved / "trusted.txt").write_text("1.1.1.1\n")
        (self.dir / "trusted.txt").write_text("1.1.1.1\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.menu.restore_settings(self.saved), [])
        self.assertEqual(list(self.dir.glob(".rolled-back-*")), [])

    def test_old_copies_are_pruned(self):
        for number in range(8):
            (self.dir / f".rolled-back-2026010{number}-000000").mkdir()
        self.menu.prune_rolled_back(keep=5)
        self.assertEqual(len(list(self.dir.glob(".rolled-back-*"))), 5)
        self.assertTrue((self.dir / ".rolled-back-20260107-000000").exists())
        self.assertFalse((self.dir / ".rolled-back-20260100-000000").exists())


class MenuShebang(unittest.TestCase):
    def test_menu_runs_isolated(self):
        first = (ROOT / "build" / "fw-menu").read_text().splitlines()[0]
        self.assertEqual(first, "#!/usr/bin/python3 -I")


class DayOneFindings(unittest.TestCase):
    """Находки агента, день 1."""
    BOM = "\ufeff"

    def test_removing_the_first_address_from_a_bom_file_works(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            menu.DIRECTORY = directory
            menu.TRUSTED = directory / "trusted.txt"
            menu.TRUSTED.write_bytes((self.BOM + "1.1.1.1\n2.2.2.2\n").encode())
            menu.ssh_client = lambda: None
            menu.offer_apply = lambda: None
            answers = iter(["1", "да"])
            menu.input = lambda prompt="": next(answers)
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                menu.remove_trusted()
            text = menu.TRUSTED.read_text(encoding="utf-8-sig")
            self.assertNotIn("1.1.1.1", text)
            self.assertIn("2.2.2.2", text)
            self.assertIn("Удалено: 1.1.1.1", out.getvalue())

    def test_first_extra_address_with_bom_is_labelled(self):
        menu = load_menu()
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            menu.DIRECTORY = directory
            (directory / "scanner-cache").mkdir()
            (directory / "extra.txt").write_bytes((self.BOM + "198.51.100.0/24\n").encode())
            sources = menu.load_scanner_sources()
            self.assertEqual(menu.owner_of("198.51.100.7", sources), "ваш список")

    def test_unquoted_value_with_a_space_is_an_error(self):
        text = run_updater("r4_conf_space", TEST_CONF_APPEND="GEO_PORTS=443 8443")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("ошибка при чтении fw.conf", text)
        self.assertNotIn("ВСЁ В ПОРЯДКЕ", text)

    def test_local_conf_with_the_same_mistake_is_an_error(self):
        text = run_updater("r4_local_space", TEST_LOCAL="BLOCKLIST_SSH=0 1")
        self.assertIn("ИТОГ: ОШИБКА", text)
        self.assertIn("ошибка при чтении local.conf", text)

    def test_local_conf_may_use_values_from_fw_conf(self):
        text = run_updater("r4_local_uses_fw", TEST_LOCAL='GEO_PORTS="$GEO_PORTS"')
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", text)


if __name__ == "__main__":
    unittest.main()

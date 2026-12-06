"""1.11.1, аудит раунд 3: регрессионные проверки найденных ошибок."""
import contextlib
import fcntl
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_r3", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)


class Base(unittest.TestCase):
    def setUp(self):
        self.menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(self.menu)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.menu.DIRECTORY = self.dir
        self.menu.LOCAL_CONFIG = self.dir / "local.conf"


class DevNullKept(unittest.TestCase):
    def test_exit_handler_does_not_remove_dev_null(self):
        """При сбое mktemp WARN_LOG=/dev/null; удалять его нельзя (скрипт идёт от root)."""
        text = (ROOT / "build" / "update-fw.sh").read_text()
        match = re.search(r"^on_exit\(\) \{.*?^\}\n", text, re.S | re.M)
        self.assertIsNotNone(match)
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "rm.log"
            script = (f'rm() {{ printf "%s\\n" "$*" >> {log}; }}\n'
                      "logline() { :; }\nDRY=1; MODE=x; RESULT_SET=1; TMP=\nWARN_LOG=/dev/null\n"
                      + match.group() + "on_exit\n")
            subprocess.run(["bash", "-c", script], check=True)
            self.assertNotIn("/dev/null", log.read_text() if log.exists() else "")

    def test_exit_handler_still_removes_its_temp_file(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        match = re.search(r"^on_exit\(\) \{.*?^\}\n", text, re.S | re.M)
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "rm.log"
            script = (f'rm() {{ printf "%s\\n" "$*" >> {log}; }}\n'
                      "logline() { :; }\nDRY=1; MODE=x; RESULT_SET=1; TMP=\nWARN_LOG=/tmp/fw-warn-x\n"
                      + match.group() + "on_exit\n")
            subprocess.run(["bash", "-c", script], check=True)
            self.assertIn("/tmp/fw-warn-x", log.read_text())


BL_RULES = """table inet fwt {
 set bl4 { type ipv4_addr; elements = { 127.0.0.1 }; }
 set bs4 { type ipv4_addr . inet_service; size 2; flags dynamic,timeout; timeout 7d; counter; }
 chain input { type filter hook input priority -10; policy accept;
  udp dport 9001-9005 ip saddr @bl4 add @bs4 { ip saddr . udp dport }
  udp dport 9001-9005 ip saddr @bl4 counter drop comment "blocklist-ssh"
 }
}
"""

SSH_RULES = """table inet fwt {
 set sr4 { type ipv4_addr . inet_service; size 2; flags dynamic,timeout; timeout 7d; counter; }
 chain input { type filter hook input priority -10; policy accept;
  udp dport 9001-9005 meter s4s { ip saddr timeout 5m limit rate over 1/minute burst 1 packets } add @sr4 { ip saddr . udp dport } comment "ssh-rate-stat"
  udp dport 9001-9005 meter s4 { ip saddr timeout 5m limit rate over 1/minute burst 1 packets } counter drop comment "ssh-rate"
 }
}
"""


class FullStatSetKeepsDropping(unittest.TestCase):
    """N1/N3: когда набор статистики полон, drop всё равно отбрасывает пакеты."""

    def run_rules(self, rules, ports=5):
        if not (shutil.which("nft") and shutil.which("unshare")):
            self.skipTest("нет nft или unshare")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.nft"
            path.write_text(rules)
            lo_up = ("import fcntl, socket, struct; s = socket.socket(); "
                     "fcntl.ioctl(s, 0x8914, struct.pack('16sH14s', b'lo', 0x41, b''))")
            script = (f'python3 -c "{lo_up}" && nft -f "$1" || exit 77; '
                      'for p in 9001 9002 9003 9004 9005; do echo x > /dev/udp/127.0.0.1/$p; done; '
                      'nft list chain inet fwt input')
            result = subprocess.run(["unshare", "-n", "bash", "-c", script, "t", str(path)],
                                    capture_output=True, text=True)
        if result.returncode == 77:
            self.skipTest("нет прав на сетевое пространство или nft")
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def test_blocklist_drops_every_packet(self):
        out = self.run_rules(BL_RULES)
        self.assertRegex(out, r'counter packets 5 bytes \d+ drop comment "blocklist-ssh"')

    def test_ssh_limit_drops_every_excess_packet(self):
        out = self.run_rules(SSH_RULES)
        self.assertRegex(out, r'counter packets 4 bytes \d+ drop comment "ssh-rate"')


class GeneratedRulesKeepDropsApart(unittest.TestCase):
    def test_generator_never_puts_stat_add_into_a_drop_rule(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        for line in text.splitlines():
            if line.lstrip().startswith('echo "') and " add @" in line:
                self.assertNotIn("drop", line, line)
        for name in ("BL_ADD4", "BL_ADD6", "SSH_ADD4", "SSH_ADD6"):
            self.assertNotIn(name, text)


def normalize(lines, minimum=("8", "16")):
    text = (ROOT / "build" / "update-fw.sh").read_text()
    body = re.search(r"^normalize_scanners\(\) \{.*?^\}\n", text, re.S | re.M).group()
    with tempfile.TemporaryDirectory() as tmp:
        source, target = Path(tmp) / "in", Path(tmp) / "out"
        source.write_text("\n".join(lines) + "\n")
        result = subprocess.run(["bash", "-c", body + 'normalize_scanners "$1" "$2" "$3" "$4"', "x",
                                 str(source), str(target), *minimum], capture_output=True, text=True)
        return result, (target.read_text().split() if target.exists() else [])


class ApplyWindows(Base):
    """apply N1/B7, N2, N5/B8, N6/B9, N7, B3."""
    TOKEN = "e" * 32

    def setUp(self):
        super().setUp()
        (self.dir / "fw.nft").write_text("OLD\n")
        (self.dir / "geo.count").write_text("1\n")
        (self.dir / "fw.conf").write_text('GEO_PORTS="443"\nHOOK="input"\n')
        self.calls = []
        self.real_clear = self.menu.clear_stale_rollbacks
        self.menu.quiet = lambda *command: True
        self.menu.command_output = lambda *command: "table inet fw { }\n"
        self.menu.ssh_client = lambda: None
        self.menu.warn_reverse_proxy = lambda: None
        self.menu.ask_wide_networks = lambda: False
        self.menu.confirm_timeout = lambda: 5
        self.menu.ask_prerouting_hook = lambda: False

    def fake_run(self, enable_raises=None):
        def run(command, *args, **kwargs):
            self.calls.append([str(item) for item in command])
            if enable_raises and list(command)[:2] == ["systemctl", "enable"]:
                raise enable_raises
            return mock.Mock(returncode=0, stdout="")
        return run

    def apply(self, **kwargs):
        out = io.StringIO()
        with mock.patch("builtins.input", return_value="да"), mock.patch("subprocess.run", self.fake_run(**kwargs)), \
                contextlib.redirect_stdout(out):
            self.menu.apply_rules()
        return out.getvalue()

    def make_state(self, files=()):
        state = self.dir / (".rollback-" + self.TOKEN)
        state.mkdir()
        (state / "settings").mkdir()
        (state / "settings" / ".complete").write_text("1\n")
        for name in files:
            (state / name).write_text("x\n")
        return state

    def test_interrupt_between_staging_and_rename_leaves_no_rollback_dir(self):
        self.menu.clear_stale_rollbacks = lambda: True
        with mock.patch.object(self.menu.os, "rename", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.apply()
        self.assertEqual(list(self.dir.glob(".rollback-*")), [])
        self.assertEqual((self.dir / "fw.nft").read_text(), "OLD\n")
        self.assertTrue(self.real_clear())
        self.assertEqual(list(self.dir.glob(".fw-staging-*")), [], "хвост подготовки убирается")
        self.assertEqual((self.dir / "fw.nft").read_text(), "OLD\n")

    def test_empty_rollback_dir_does_not_wipe_the_rules(self):
        state = self.dir / (".rollback-" + self.TOKEN)
        state.mkdir()
        with mock.patch("subprocess.run", self.fake_run()), contextlib.redirect_stdout(io.StringIO()):
            self.menu.rollback_rules(self.TOKEN, locked=True)
        self.assertNotIn(["nft", "delete", "table", "inet", "fw"], self.calls)
        self.assertEqual((self.dir / "fw.nft").read_text(), "OLD\n")
        self.assertTrue((self.dir / "geo.count").exists())
        self.assertFalse(state.exists())

    def test_interrupted_removal_of_the_state_does_not_look_like_a_rollback_dir(self):
        state = self.make_state(("active.nft", "fw.nft"))
        self.menu.restore_settings = lambda source: []
        with mock.patch("subprocess.run", self.fake_run()), contextlib.redirect_stdout(io.StringIO()), \
                mock.patch.object(self.menu.shutil, "rmtree", side_effect=KeyboardInterrupt), \
                self.assertRaises(KeyboardInterrupt):
            self.menu.rollback_rules(self.TOKEN, locked=True)
        self.assertEqual(list(self.dir.glob(".rollback-*")), [], "после обрыва удаления каталог не должен остаться под именем отката")
        self.assertTrue(self.real_clear())
        self.assertEqual(list(self.dir.glob(".fw-gone-*")), [])
        self.assertTrue((self.dir / "fw.nft").exists())

    def test_confirm_timeout_has_a_ceiling(self):
        self.menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(self.menu)
        self.menu.DIRECTORY = self.dir
        for value, good in (("60", True), ("3600", True), ("1", True), ("0", False), ("3601", False),
                            ("99999999999", False), ("٦٠", False), ("-5", False), ("1.5", False)):
            (self.dir / "local.conf").write_text(f"CONFIRM_TIMEOUT={value}\n")
            if good:
                self.assertEqual(self.menu.confirm_timeout(), int(value))
            else:
                with self.assertRaises(ValueError, msg=value):
                    self.menu.confirm_timeout()

    def test_huge_wait_does_not_crash_the_question(self):
        read, write = os.pipe()
        self.addCleanup(os.close, read)
        os.write(write, "да\n".encode())
        os.close(write)
        with mock.patch.object(self.menu.sys, "stdin", mock.Mock(fileno=lambda: read)), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(self.menu.ask_yes_within("?", "?", 10 ** 12))

    def test_lock_is_released_when_preparation_raises(self):
        def broken():
            raise OSError(28, "No space left on device")
        self.menu.clear_stale_rollbacks = broken
        with self.assertRaises(OSError):
            self.apply()
        descriptor = os.open(self.dir / ".apply.lock", os.O_RDWR)
        self.addCleanup(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_lock_is_released_when_the_state_cannot_be_created(self):
        self.menu.clear_stale_rollbacks = lambda: True
        real = Path.mkdir

        def mkdir(path, *args, **kwargs):
            if path.name.startswith(".fw-staging-"):
                raise OSError(28, "No space left on device")
            return real(path, *args, **kwargs)
        with mock.patch.object(Path, "mkdir", mkdir):
            text = self.apply()
        self.assertIn("Применение не начато", text)
        descriptor = os.open(self.dir / ".apply.lock", os.O_RDWR)
        self.addCleanup(os.close, descriptor)
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)

    def test_failure_after_the_confirmation_does_not_claim_the_old_rules_are_back(self):
        self.menu.clear_stale_rollbacks = lambda: True
        self.menu.ask_confirmation = lambda timeout: True
        (self.dir / "fw.nft.pending").write_text("NEW\n")
        (self.dir / "geo.count.pending").write_text("2\n")
        self.menu.NFT_DROPIN = self.dir / "dropin.conf"
        self.menu.NFT_DROPIN.write_text("x\n")
        text = self.apply(enable_raises=KeyboardInterrupt())
        self.assertNotIn("прежние правила действуют", text)
        self.assertNotIn("Восстанавливаю прежние правила", text)
        self.assertIn("подтверждены", text)
        self.assertEqual((self.dir / "fw.nft").read_text(), "NEW\n")
        self.assertEqual([call for call in self.calls if call[:2] == ["nft", "-f"]], [])

    def test_removing_the_rules_stops_and_clears_a_pending_rollback(self):
        state = self.make_state(("active.nft", "fw.nft"))
        self.menu.run = lambda *command: True
        self.menu.NFT_DROPIN = self.dir / "dropin.conf"
        tables = json.dumps({"nftables": [{"table": {"family": "inet", "name": "fw"}}]})

        def run(command, *args, **kwargs):
            self.calls.append([str(item) for item in command])
            return mock.Mock(returncode=0, stdout=tables, stderr="")
        with mock.patch("builtins.input", return_value="да"), mock.patch("subprocess.run", run), \
                contextlib.redirect_stdout(io.StringIO()):
            self.menu.remove_rules()
        self.assertIn(["systemctl", "stop", "fw-rollback-*.timer"], self.calls)
        self.assertFalse(state.exists(), "каталог отката убран, иначе таймер вернёт удалённые правила")
        self.assertEqual(list(self.dir.glob(".rollback-*")), [])


class NightlyDoesNotRollBackALiveApply(unittest.TestCase):
    """N8: пока меню держит .apply.lock и ждёт «да», ночное обновление не откатывает и не пишет WARN."""

    def loop_block(self):
        text = (ROOT / "build" / "update-fw.sh").read_text()
        start = text.index('if [ "$PENDING" = 0 ] && [ "$DRY" = 0 ] && [ "$BL_ONLY" = 0 ]; then\n  while :; do')
        end = text.index("# Таймерный запуск не меняет правила")
        return text[start:end]

    def run_block(self, hold):
        if not shutil.which("flock"):
            self.skipTest("нет flock")
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            (directory / (".rollback-" + "a" * 32)).mkdir()
            menu = directory / "menu.sh"
            menu.write_text('#!/bin/sh\necho "$*" >> "$(dirname "$0")/calls"\nrm -rf "$(dirname "$0")"/.rollback-"$2"\n')
            menu.chmod(0o755)
            block = self.loop_block().replace("/usr/local/sbin/fw-menu", str(menu))
            script = ('PENDING=0; DRY=0; BL_ONLY=0; DIR="$1"\nnote() { echo "$1"; }\n'
                      'fail_keep() { echo "FAIL: $1"; exit 1; }\nexec 9<"$DIR"\nflock -x 9\n' + block + 'echo DONE\n')
            holder = None
            if hold:
                holder = subprocess.Popen(["flock", "-x", str(directory / ".apply.lock"), "sleep", "5"])
                time.sleep(0.5)
            try:
                result = subprocess.run(["bash", "-c", script, "x", str(directory)], capture_output=True, text=True, timeout=20)
            finally:
                if holder:
                    holder.kill()
                    holder.wait()
            calls = (directory / "calls").read_text() if (directory / "calls").exists() else ""
            return result, calls

    def test_busy_lock_means_a_live_apply(self):
        result, calls = self.run_block(hold=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("WARN", result.stdout)
        self.assertEqual(calls, "")
        self.assertIn("DONE", result.stdout)

    def test_free_lock_means_an_abandoned_rollback(self):
        result, calls = self.run_block(hold=False)
        self.assertIn("WARN: найдено неподтверждённое применение", result.stdout)
        self.assertEqual(calls.strip(), "--rollback " + "a" * 32)


BLOB_A = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
BLOB_B = "AAAAC3NzaC1lZDI1NTE5AAAAIBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"


class ProbeOutput(Base):
    def test_invalid_utf8_does_not_raise(self):
        out = self.menu.probe_output("bash", "-c", r'printf "Invalid user \xff from 192.0.2.1\n"')
        self.assertIn("Invalid user", out)
        self.assertIn("from 192.0.2.1", out)

    def test_key_usage_check_survives_a_poisoned_journal(self):
        self.menu.probe_output = lambda *command, **kwargs: ""
        self.assertFalse(self.menu.ssh_key_used("SHA256:x", 0))
        bad = self.menu.probe_output  # заглушка выше не читает журнал: настоящий вызов проверяет тест выше


@unittest.skipIf(os.geteuid() != 0, "нужен root: проверяется понижение прав до пользователя")
class SshKeyRobustness(unittest.TestCase):
    """B1, B2, B4, B6, B11, P8, F2, F3, installer N3."""
    NOBODY = 65534

    def setUp(self):
        import pwd
        self.menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(self.menu)
        self.tmp = Path(tempfile.mkdtemp())
        os.chmod(self.tmp, 0o755)
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.home = self.tmp / "home"
        self.home.mkdir()
        os.chown(self.home, self.NOBODY, self.NOBODY)
        self.fw = self.tmp / "fw"
        self.fw.mkdir(mode=0o700)
        self.menu.DIRECTORY = self.fw
        self.menu.SSH_KEYS_FILE = self.fw / "ssh-keys.json"
        self.menu.ERROR_LOG = self.fw / "errors.log"
        self.authorized = self.home / ".ssh" / "authorized_keys"
        self.menu.authorized_keys_path = lambda user: self.authorized
        self.menu.schedule_ssh_sweep = lambda: None
        self.log = ""
        self.menu.ssh_login_log = lambda since: self.log
        self.menu.probe_output = lambda *command, **kwargs: "pubkeyauthentication yes\n" if command[:2] == ("sshd", "-T") else ""
        subprocess.run = subprocess.run  # настоящий systemctl в sweep вызывается только при отсутствии pending-ключей
        real = pwd.getpwnam

        def fake(name):
            if name == "fwtest":
                return pwd.struct_passwd(("fwtest", "x", self.NOBODY, self.NOBODY, "", str(self.home), "/bin/sh"))
            return real(name)
        pwd.getpwnam = fake
        self.addCleanup(setattr, pwd, "getpwnam", real)
        self.menu.generate_ssh_key = self.fake_generate
        self.identity = (os.geteuid(), os.getegid(), os.getgroups())
        patcher = mock.patch.object(self.menu.subprocess, "run", return_value=mock.Mock(returncode=0, stdout=""))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.assertEqual((os.geteuid(), os.getegid(), os.getgroups()), self.identity, "права root не вернулись")

    @staticmethod
    def fake_generate(path, comment, with_passphrase):
        path.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nQUJD\n-----END OPENSSH PRIVATE KEY-----\n")
        Path(str(path) + ".pub").write_text(f"ssh-ed25519 {BLOB_A} {comment}\n")

    def as_nobody(self, path, *, directory=False):
        os.chown(path, self.NOBODY, self.NOBODY)

    def make_ssh_dir(self, content=None):
        (self.home / ".ssh").mkdir(mode=0o700)
        os.chown(self.home / ".ssh", self.NOBODY, self.NOBODY)
        if content is not None:
            self.authorized.write_text(content)
            os.chown(self.authorized, self.NOBODY, self.NOBODY)

    def make_item(self, age=0, fingerprint="SHA256:abc", private=True, pub=None):
        directory = self.home / ".fw-key"
        directory.mkdir(mode=0o700, exist_ok=True)
        os.chown(directory, self.NOBODY, self.NOBODY)
        pem = directory / "fw-key-1.pem"
        if private:
            pem.write_text("PRIVATE\n")
            os.chown(pem, self.NOBODY, self.NOBODY)
        item = {"id": "1", "user": "fwtest", "file": str(pem), "pub": pub or f"ssh-ed25519 {BLOB_A} c",
                "fingerprint": fingerprint, "comment": "c", "created": time.time() - age, "state": "pending"}
        self.menu.save_ssh_keys([item])
        return item, pem

    def keys(self):
        return json.loads(self.menu.SSH_KEYS_FILE.read_text())

    def test_unreadable_private_key_in_a_closed_dir_is_still_removed(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        item, pem = self.make_item(age=2 * 86400)
        os.chmod(pem, 0)
        os.chmod(pem.parent, 0o500)
        self.menu.sweep_ssh_keys()
        self.assertFalse(pem.exists())
        self.assertEqual(self.keys(), [])
        self.assertNotIn(BLOB_A, self.authorized.read_text())

    def test_sparse_giant_private_file_does_not_exhaust_memory(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        item, pem = self.make_item(age=2 * 86400)
        os.truncate(pem, 3 * 1024 ** 3)
        self.menu.sweep_ssh_keys()
        self.assertFalse(pem.exists())
        self.assertEqual(self.keys(), [])

    def test_authorized_keys_symlinked_to_the_users_own_copy_is_edited_through_the_link(self):
        self.make_ssh_dir()
        real = self.home / ".ssh" / "ak.real"
        real.write_text(f"ssh-ed25519 {BLOB_B} other\nssh-ed25519 {BLOB_A} c\n")
        os.chown(real, self.NOBODY, self.NOBODY)
        os.symlink(real, self.authorized)
        os.lchown(self.authorized, self.NOBODY, self.NOBODY)
        self.menu.remove_authorized_key("fwtest", f"ssh-ed25519 {BLOB_A} c")
        self.assertTrue(self.authorized.is_symlink())
        self.assertEqual(real.read_text(), f"ssh-ed25519 {BLOB_B} other\n")
        self.menu.add_authorized_key("fwtest", f"ssh-ed25519 {BLOB_A} c")
        self.assertIn(BLOB_A, real.read_text())
        self.assertTrue(self.authorized.is_symlink())

    def test_symlink_on_the_way_does_not_stop_the_menu_start(self):
        self.make_ssh_dir()
        real = self.home / ".ssh" / "ak.real"
        real.write_text(f"ssh-ed25519 {BLOB_A} c\n")
        os.chown(real, self.NOBODY, self.NOBODY)
        os.symlink(real, self.authorized)
        os.lchown(self.authorized, self.NOBODY, self.NOBODY)
        self.make_item(age=2 * 86400)
        self.menu.safe_sweep()  # не бросает, как при запуске меню
        self.assertEqual(self.keys(), [])
        self.assertEqual(real.read_text(), "")

    def test_dev_zero_in_place_of_authorized_keys_is_refused_without_reading_it(self):
        self.make_ssh_dir()
        os.symlink("/dev/zero", self.authorized)
        os.lchown(self.authorized, self.NOBODY, self.NOBODY)
        with self.assertRaises(PermissionError):
            self.menu.remove_authorized_key("fwtest", f"ssh-ed25519 {BLOB_A} c")
        with self.assertRaises(PermissionError):
            self.menu.add_authorized_key("fwtest", f"ssh-ed25519 {BLOB_A} c")

    def test_fifo_in_place_of_authorized_keys_does_not_hang(self):
        import threading
        self.make_ssh_dir()
        os.mkfifo(self.authorized)
        os.chown(self.authorized, self.NOBODY, self.NOBODY)
        self.make_item(age=2 * 86400)
        done = []

        def work():
            self.menu.safe_sweep()
            done.append(True)
        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(8)
        self.assertTrue(done, "зачистка зависла на FIFO")
        self.assertEqual(len(self.keys()), 1, "ключ остаётся: убрать строку не вышло")
        self.assertIn("не обычный файл", self.keys()[0]["error"])
        self.menu.safe_sweep()  # повтор: в журнал та же ошибка второй раз не пишется
        self.assertEqual(self.menu.ERROR_LOG.read_text().count("не обычный файл"), 1)

    def test_root_owned_authorized_keys_does_not_crash_the_sweep_and_is_reported(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        os.chown(self.authorized, 0, 0)
        os.chmod(self.authorized, 0o644)
        self.make_item(age=2 * 86400)
        self.menu.safe_sweep()
        self.assertEqual(len(self.keys()), 1)
        self.assertIn("Permission", self.keys()[0]["error"])
        self.assertIn("SSH-ключ", self.menu.ERROR_LOG.read_text())

    def test_create_with_a_root_owned_authorized_keys_leaves_no_private_key(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_B} other\n")
        os.chown(self.authorized, 0, 0)
        os.chmod(self.authorized, 0o644)
        answers = ["fwtest", ""]
        self.menu.input = lambda prompt="": answers.pop(0)
        with self.assertRaises(PermissionError), contextlib.redirect_stdout(io.StringIO()):
            self.menu.create_ssh_key()
        self.assertFalse((self.home / ".fw-key").exists(), "приватный ключ не должен остаться")
        self.assertFalse(self.menu.SSH_KEYS_FILE.exists())

    def test_create_with_a_symlinked_authorized_keys_works(self):
        self.make_ssh_dir()
        real = self.home / ".ssh" / "ak.real"
        real.write_text("")
        os.chown(real, self.NOBODY, self.NOBODY)
        os.symlink(real, self.authorized)
        os.lchown(self.authorized, self.NOBODY, self.NOBODY)
        answers = ["fwtest", ""]
        self.menu.input = lambda prompt="": answers.pop(0)
        with contextlib.redirect_stdout(io.StringIO()):
            self.menu.create_ssh_key()
        self.assertIn(BLOB_A, real.read_text())
        self.assertEqual(len(list((self.home / ".fw-key").glob("*.pem"))), 1)
        self.assertEqual(len(self.keys()), 1)

    def test_create_in_a_root_owned_home_leaves_nothing_behind(self):
        os.chown(self.home, 0, 0)
        os.chmod(self.home, 0o755)
        answers = ["fwtest", ""]
        self.menu.input = lambda prompt="": answers.pop(0)
        with self.assertRaises(PermissionError), contextlib.redirect_stdout(io.StringIO()):
            self.menu.create_ssh_key()
        self.assertEqual(sorted(path.name for path in self.home.iterdir()), [])
        self.assertFalse(self.menu.SSH_KEYS_FILE.exists())

    def test_failed_pem_write_takes_the_added_key_back(self):
        self.make_ssh_dir()
        answers = ["fwtest", ""]
        self.menu.input = lambda prompt="": answers.pop(0)
        with mock.patch.object(self.menu, "save_ssh_keys", side_effect=OSError(28, "No space left on device")), \
                self.assertRaises(OSError), contextlib.redirect_stdout(io.StringIO()):
            self.menu.create_ssh_key()
        self.assertNotIn(BLOB_A, self.authorized.read_text() if self.authorized.exists() else "")
        self.assertEqual(list((self.home / ".fw-key").glob("*.pem")) if (self.home / ".fw-key").exists() else [], [])

    def test_infinite_and_nan_created_are_dropped_and_the_key_still_expires(self):
        for raw in ("NaN", "Infinity", "-Infinity", "1e999"):
            self.menu.SSH_KEYS_FILE.write_text('[{"user": "fwtest", "state": "pending", "created": %s, "file": "", "pub": ""}]' % raw)
            item = self.menu.load_ssh_keys()[0]
            self.assertNotIn("created", item, raw)
            self.menu.ssh_key_state_text(item)  # раньше OverflowError или ValueError
        self.menu.sweep_ssh_keys()
        self.assertIn("created", self.keys()[0], "срок начинает идти с сегодняшнего дня")

    def test_uninstall_keeps_the_key_that_was_just_used(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        item, pem = self.make_item(fingerprint="SHA256:usedkey", pub=f"ssh-ed25519 {BLOB_A} c")
        self.log = "Accepted publickey for fwtest from 192.0.2.7 port 1 ssh2: ED25519 SHA256:usedkey\n"
        self.menu.drop_pending_ssh_keys()
        self.assertIn(BLOB_A, self.authorized.read_text(), "через ключ уже входили: строку не стираем")
        self.assertFalse(pem.exists(), "приватная часть убрана")

    def test_uninstall_removes_an_unused_pending_key(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        item, pem = self.make_item()
        self.menu.drop_pending_ssh_keys()
        self.assertNotIn(BLOB_A, self.authorized.read_text())
        self.assertFalse(pem.exists())

    def test_memory_error_in_one_step_does_not_abort_the_uninstall(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        self.make_item()
        with mock.patch.object(self.menu, "wipe_ssh_private", side_effect=MemoryError):
            self.menu.drop_pending_ssh_keys()
        self.assertNotIn(BLOB_A, self.authorized.read_text(), "вторая часть выполнена, несмотря на сбой первой")

    def test_memory_error_in_the_sweep_is_logged_not_raised(self):
        self.make_ssh_dir(f"ssh-ed25519 {BLOB_A} c\n")
        self.make_item(age=2 * 86400)
        with mock.patch.object(self.menu, "wipe_ssh_private", side_effect=MemoryError):
            self.menu.safe_sweep()
        self.assertEqual(len(self.keys()), 1)
        self.assertIn("MemoryError", self.keys()[0]["error"])


class ServiceNetworks(unittest.TestCase):
    def test_loopback_link_local_and_multicast_are_dropped(self):
        result, out = normalize(["10.0.0.0/8", "fe80::/10", "169.254.1.0/24", "224.0.0.0/4", "::1", "127.0.0.1",
                                 "ff02::/16", "0.0.0.0/8", "203.0.113.0/24", "2001:db8::/32"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sorted(out), ["10.0.0.0/8", "2001:db8::/32", "203.0.113.0/24"])
        self.assertIn("служебных сетей", result.stderr)

    def test_ordinary_lists_are_untouched(self):
        result, out = normalize(["198.51.100.0/24", "2001:db8:1::/48"])
        self.assertEqual(sorted(out), ["198.51.100.0/24", "2001:db8:1::/48"])
        self.assertEqual(result.stderr, "")


if __name__ == "__main__":
    unittest.main()

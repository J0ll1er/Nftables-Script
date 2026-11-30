"""Сторож правил: update-fw.sh --watchdog, юниты в установщике, строка в статусе, удаление."""
import contextlib
import importlib.machinery
import importlib.util
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import textwrap
import time
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
RULES = "add table inet fw\ndelete table inet fw\ntable inet fw {\n chain input {\n  type filter hook input priority 0; policy accept;\n }\n}\n"

NFT_STUB = r'''#!/bin/bash
echo "nft $*" >> "$STUB_DIR/nft_calls"
case "$*" in
  "list chain inet fw input")
    if [ -e "$STUB_DIR/restored" ] || [ "${STUB_CHAIN:-ok}" = ok ]; then
      printf 'table inet fw {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t\tiif "lo" accept\n\t}\n}\n'; exit 0
    elif [ "${STUB_CHAIN}" = empty ]; then
      printf 'table inet fw {\n\tchain input {\n\t\ttype filter hook input priority filter; policy accept;\n\t}\n}\n'; exit 0
    fi
    echo "Error: No such file or directory" >&2; exit 1 ;;
  "list chain ip nat DOCKER")
    [ "${STUB_DOCKER_CHAIN:-present}" = present ] && exit 0
    echo "Error: No such file or directory" >&2; exit 1 ;;
  "-f "*)
    if [ "${STUB_RESTORE_FAIL:-0}" = 1 ]; then echo "Error: syntax error" >&2; exit 1; fi
    cp "$2" "$STUB_DIR/nft_snapshot"; touch "$STUB_DIR/restored"; exit 0 ;;
esac
exit 0
'''
SYSTEMCTL_STUB = r'''#!/bin/bash
echo "systemctl $*" >> "$STUB_DIR/systemctl_calls"
case "$1 $2 $3" in
  "is-enabled --quiet fw-update.timer") exit "${STUB_TIMER_ENABLED:-0}" ;;
  "is-active --quiet docker") exit "${STUB_DOCKER:-1}" ;;
esac
exit 0
'''
LOGGER_STUB = r'''#!/bin/bash
echo "logger $*" >> "$STUB_DIR/logger_calls"
'''


class Watchdog(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.fw = self.base / "fw"
        self.fw.mkdir()
        stubs = self.base / "stubs"
        stubs.mkdir()
        for name, body in (("nft", NFT_STUB), ("systemctl", SYSTEMCTL_STUB), ("logger", LOGGER_STUB)):
            (stubs / name).write_text(body)
            (stubs / name).chmod(0o755)
        script = (ROOT / "build" / "update-fw.sh").read_text().replace("DIR=/opt/fw\n", f"DIR={self.fw}\n", 1)
        (self.fw / "update-fw.sh").write_text(script)
        (self.fw / "update-fw.sh").chmod(0o755)
        (self.fw / "fw.nft").write_text(RULES)
        self.env = {**os.environ, "STUB_DIR": str(self.base), "PATH": f"{stubs}:{os.environ['PATH']}"}

    def tearDown(self):
        self.tmp.cleanup()

    def run_watchdog(self, **env):
        result = subprocess.run([str(self.fw / "update-fw.sh"), "--watchdog"], env={**self.env, **env},
                                text=True, capture_output=True, timeout=30)
        return result

    def read(self, name):
        path = self.base / name
        return path.read_text() if path.exists() else ""

    def test_intact_chain_does_nothing(self):
        result = self.run_watchdog(STUB_CHAIN="ok")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.base / "nft_snapshot").exists())
        self.assertEqual(self.read("logger_calls"), "")
        self.assertFalse((self.fw / "errors.log").exists())

    def test_missing_chain_is_restored_from_snapshot(self):
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read("nft_snapshot"), RULES)
        self.assertIn("сторож вернул", result.stdout)
        log = (self.fw / "errors.log").read_text()
        self.assertRegex(log, r"watchdog WARN: правила inet fw пропали, сторож вернул их из fw\.nft")
        self.assertIn("-t fw-watchdog -p auth.warning", self.read("logger_calls"))

    def test_empty_chain_is_restored(self):
        result = self.run_watchdog(STUB_CHAIN="empty")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.read("nft_snapshot"), RULES)

    def test_failed_restore_is_reported(self):
        result = self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("не смог", result.stderr)
        self.assertIn("syntax error", result.stderr)
        self.assertRegex((self.fw / "errors.log").read_text(), r"watchdog ERR: правила inet fw пропали, сторож не смог")
        self.assertIn("-p auth.err", self.read("logger_calls"))

    def test_restore_reloads_the_saved_blocklist_afterwards(self):
        # Находка 14: снимок хранит blocklist.de на момент полного обновления; после восстановления грузим свежий кэш.
        (self.fw / "fw.conf").write_text('GEO_PORTS="443"\nHOOK="input"\n')
        (self.fw / "scanner-cache").mkdir()
        (self.fw / "scanner-cache" / "blocklist_ssh").write_text("198.51.100.7\n")
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.read("nft_calls")
        self.assertLess(calls.index("-f "), calls.index("list set inet fw bl4"),
                        "список должен грузиться после восстановления правил (и без занятых замков)")

    def test_failed_blocklist_reload_does_not_fail_the_restore(self):
        result = self.run_watchdog(STUB_CHAIN="missing")  # fw.conf нет: загрузка кэша обязана тихо уступить
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_same_failure_is_reported_once_not_every_five_minutes(self):
        # Находка 15: битый fw.nft писал ошибку в журнал и в syslog при каждом запуске сторожа.
        first = self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        second = self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.assertEqual(first.returncode, 1)
        self.assertEqual(second.returncode, 1)
        self.assertEqual((self.fw / "errors.log").read_text().count("сторож не смог"), 1)
        self.assertEqual(self.read("logger_calls").count("auth.err"), 1)
        self.assertEqual(second.stderr, "")

    def test_a_different_failure_is_reported_again(self):
        self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        (self.fw / "fw.nft").write_text(RULES + "\n")
        self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.assertEqual(self.read("logger_calls").count("auth.err"), 2)

    def test_success_forgets_the_old_failure(self):
        self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.run_watchdog(STUB_CHAIN="missing")
        (self.base / "restored").unlink()
        self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.assertEqual(self.read("logger_calls").count("auth.err"), 2)

    def test_silent_when_autoupdate_is_disabled(self):
        result = self.run_watchdog(STUB_CHAIN="missing", STUB_TIMER_ENABLED="1")
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.base / "nft_snapshot").exists())
        self.assertEqual(self.read("logger_calls"), "")

    def test_silent_without_snapshot(self):
        (self.fw / "fw.nft").unlink()
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.base / "nft_snapshot").exists())

    def test_silent_while_apply_waits_for_confirmation(self):
        (self.fw / (".rollback-" + "a" * 32)).mkdir()
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0)
        self.assertFalse((self.base / "nft_snapshot").exists())

    def test_stray_rollback_name_does_not_disable_the_watchdog(self):
        # Посторонний каталог .rollback-test не должен навсегда отключать сторож: настоящие имена — 32 hex-символа.
        (self.fw / ".rollback-test").mkdir()
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0)
        self.assertTrue((self.base / "nft_snapshot").exists())

    def _hold(self, target):
        holder = subprocess.Popen(["flock", "-x", str(target), "sleep", "5"])
        time.sleep(0.5)
        self.addCleanup(holder.kill)
        self.addCleanup(holder.wait)

    def test_silent_while_apply_lock_is_held(self):
        lock = self.fw / ".apply.lock"
        lock.touch()
        self._hold(lock)
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.base / "nft_snapshot").exists())

    def test_silent_while_updater_holds_directory_lock(self):
        self._hold(self.fw)
        result = self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.base / "nft_snapshot").exists())

    def test_docker_hint_when_docker_rules_vanished_too(self):
        result = self.run_watchdog(STUB_CHAIN="missing", STUB_DOCKER="0", STUB_DOCKER_CHAIN="missing")
        self.assertIn("перезапусти Docker", result.stdout)
        self.assertIn("перезапусти Docker", (self.fw / "errors.log").read_text())

    def test_no_docker_hint_when_docker_rules_are_intact(self):
        result = self.run_watchdog(STUB_CHAIN="missing", STUB_DOCKER="0", STUB_DOCKER_CHAIN="present")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("Docker", result.stdout)
        self.assertNotIn("Docker", (self.fw / "errors.log").read_text())

    def test_no_docker_hint_without_docker(self):
        result = self.run_watchdog(STUB_CHAIN="missing", STUB_DOCKER="1", STUB_DOCKER_CHAIN="missing")
        self.assertNotIn("Docker", result.stdout)

    def test_error_log_is_created_private(self):
        self.run_watchdog(STUB_CHAIN="missing")
        self.assertEqual((self.fw / "errors.log").stat().st_mode & 0o777, 0o600)

    def test_watchdog_does_not_touch_last_result(self):
        (self.fw / "last-result").write_text("ok\n")
        self.run_watchdog(STUB_CHAIN="missing", STUB_RESTORE_FAIL="1")
        self.assertEqual((self.fw / "last-result").read_text(), "ok\n")


CAN_REAL = os.geteuid() == 0 and shutil.which("nft") and shutil.which("unshare") and shutil.which("flock")

REAL_SCENARIO = textwrap.dedent('''
    set -eu
    fw=$1; base=$2
    nft -f - <<'EOF'
    add table inet fw
    delete table inet fw
    table inet fw {
      set tr4 { type ipv4_addr; flags interval; auto-merge; elements = { 192.0.2.10 } }
      chain input {
        type filter hook input priority 0; policy accept;
        ip saddr @tr4 accept comment "trusted"
        tcp dport 22 counter accept comment "ssh"
        tcp dport 9999 counter drop comment "closed"
      }
    }
    EOF
    { echo "add table inet fw"; echo "delete table inet fw"; nft -s list table inet fw; } > "$fw/fw.nft"
    before=$(nft -j list chain inet fw input | grep -o '"rule"' | wc -l)
    echo "rules_before=$before"
    "$fw/update-fw.sh" --watchdog; echo "intact_rc=$?"
    [ ! -s "$fw/errors.log" ] && echo "intact_log=empty"
    nft flush ruleset
    echo "after_flush=$(nft -j list chain inet fw input 2>/dev/null | grep -c '"rule"' || true)"
    "$fw/update-fw.sh" --watchdog; echo "restore_rc=$?"
    echo "rules_after=$(nft -j list chain inet fw input | grep -o '"rule"' | wc -l)"
    echo "set_back=$(nft list set inet fw tr4 | grep -c 192.0.2.10)"
    nft flush chain inet fw input
    "$fw/update-fw.sh" --watchdog; echo "empty_rc=$?"
    echo "rules_after_empty=$(nft -j list chain inet fw input | grep -o '"rule"' | wc -l)"
    "$fw/update-fw.sh" --watchdog; echo "second_rc=$?"
    echo "restores_logged=$(grep -c 'сторож вернул' "$fw/errors.log")"
''')


@unittest.skipUnless(CAN_REAL, "нужны root, nft, unshare и flock")
class WatchdogRealNft(unittest.TestCase):
    def test_restore_on_real_nftables(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fw = base / "fw"
            fw.mkdir()
            stubs = base / "stubs"
            stubs.mkdir()
            for name, body in (("systemctl", SYSTEMCTL_STUB), ("logger", LOGGER_STUB)):
                (stubs / name).write_text(body)
                (stubs / name).chmod(0o755)
            script = (ROOT / "build" / "update-fw.sh").read_text().replace("DIR=/opt/fw\n", f"DIR={fw}\n", 1)
            (fw / "update-fw.sh").write_text(script)
            (fw / "update-fw.sh").chmod(0o755)
            (base / "scenario.sh").write_text(REAL_SCENARIO)
            env = {**os.environ, "STUB_DIR": str(base), "PATH": f"{stubs}:{os.environ['PATH']}"}
            result = subprocess.run(["unshare", "-rn", "bash", str(base / "scenario.sh"), str(fw), str(base)],
                                    env=env, text=True, capture_output=True, timeout=60)
            out = result.stdout
            if result.returncode and "Operation not permitted" in result.stderr:
                self.skipTest("нельзя создать сетевое пространство: " + result.stderr.strip()[:80])
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            values = dict(line.split("=", 1) for line in out.splitlines() if "=" in line)
            self.assertEqual(values["rules_before"], "3", out)
            self.assertEqual(values["intact_rc"], "0")
            self.assertEqual(values.get("intact_log"), "empty", "целая цепочка: ничего в журнал")
            self.assertEqual(values["after_flush"], "0")
            self.assertEqual(values["restore_rc"], "0", out)
            self.assertEqual(values["rules_after"], "3", out)
            self.assertEqual(values["set_back"], "1", "наборы вернулись вместе с правилами")
            self.assertEqual(values["empty_rc"], "0")
            self.assertEqual(values["rules_after_empty"], "3", out)
            self.assertEqual(values["second_rc"], "0")
            self.assertEqual(values["restores_logged"], "2", "две реальные починки — две записи")


class WatchdogInstaller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = (REPO / "fw-install.sh").read_text(encoding="utf-8")

    def heredoc(self, marker):
        match = re.search(rf"<<'{marker}'\n(.*?)\n{marker}\n", self.text, re.S)
        self.assertIsNotNone(match, marker)
        return match.group(1)

    def test_service_runs_the_watchdog_mode(self):
        unit = self.heredoc("FW_WATCHDOG_SERVICE_FILE")
        self.assertIn("Type=oneshot", unit)
        self.assertIn("update-fw.sh --watchdog", unit)

    def exec_start(self, fw_dir):
        import shlex
        unit = self.heredoc("FW_WATCHDOG_SERVICE_FILE")
        line = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
        args = shlex.split(line[len("ExecStart="):])
        return [part.replace("/opt/fw", str(fw_dir)) for part in args]

    def test_unit_does_not_run_an_old_updater_that_lacks_the_mode(self):
        # После отката скриптов на старую версию неизвестный аргумент запустил бы полное обновление.
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ran"
            old = Path(tmp) / "update-fw.sh"
            old.write_text(f"#!/bin/sh\necho \"$*\" >> {marker}\n")  # старая версия: слов --watchdog в ней нет
            old.chmod(0o755)
            result = subprocess.run(self.exec_start(tmp), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists(), "старый скрипт не должен запускаться")

    def test_unit_runs_an_updater_that_knows_the_mode(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "ran"
            new = Path(tmp) / "update-fw.sh"
            new.write_text(f"#!/bin/sh\n# режим --watchdog есть\necho \"$*\" >> {marker}\n")
            new.chmod(0o755)
            result = subprocess.run(self.exec_start(tmp), capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(marker.read_text().strip(), "--watchdog")

    def test_timer_runs_every_five_minutes_and_after_boot(self):
        unit = self.heredoc("FW_WATCHDOG_TIMER_FILE")
        self.assertIn("OnUnitActiveSec=5min", unit)
        self.assertIn("OnBootSec=3min", unit)
        self.assertIn("WantedBy=timers.target", unit)

    def test_both_install_paths_install_and_enable_it(self):
        self.assertEqual(self.text.count('install -m 0644 "$stage/fw-watchdog.service" "$WD_SERVICE"'), 2)
        self.assertEqual(self.text.count('install -m 0644 "$stage/fw-watchdog.timer" "$WD_TIMER"'), 2)
        self.assertEqual(self.text.count("systemctl enable fw-watchdog.timer"), 2)
        self.assertEqual(self.text.count("systemctl restart fw-watchdog.timer"), 2)

    def test_install_script_is_valid_shell(self):
        subprocess.run(["bash", "-n", str(REPO / "fw-install.sh")], check=True)

    def test_unit_files_pass_systemd_analyze_if_available(self):
        if not shutil.which("systemd-analyze"):
            self.skipTest("нет systemd-analyze")
        with tempfile.TemporaryDirectory() as tmp:
            service = Path(tmp) / "fw-watchdog.service"
            timer = Path(tmp) / "fw-watchdog.timer"
            service.write_text(self.heredoc("FW_WATCHDOG_SERVICE_FILE") + "\n")
            timer.write_text(self.heredoc("FW_WATCHDOG_TIMER_FILE") + "\n")
            result = subprocess.run(["systemd-analyze", "verify", str(timer)], capture_output=True, text=True)
            bad = [line for line in result.stderr.splitlines() if "fw-watchdog" in line and "/opt/fw/update-fw.sh" not in line]
            self.assertEqual(bad, [], result.stderr)


LOADER = importlib.machinery.SourceFileLoader("fwmenu_watchdog", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)


class WatchdogMenu(unittest.TestCase):
    def setUp(self):
        self.menu = menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(menu)
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        for name in ("fw.conf", "asn.txt", "extra.txt", "trusted.txt", "update-fw.sh"):
            (self.dir / name).write_text("", encoding="utf-8")
        (self.dir / "update-fw.sh").chmod(0o755)
        menu.DIRECTORY = self.dir
        menu.TRUSTED = self.dir / "trusted.txt"
        self.watchdog = {"LoadState": "loaded", "ActiveState": "active"}
        timer = {"ActiveState": "active", "UnitFileState": "enabled"}
        service = {"LoadState": "loaded", "UnitFileState": "enabled", "Result": "success"}
        menu.probe_output = lambda *command, **kwargs: "\n".join(["", "60", "3", "0.2", "14", "0"]) + "\n" if command[0] == "bash" else ""
        menu.trusted_networks = lambda: []
        menu.blocklist_setting = lambda: True
        menu.trusted_names = lambda: []
        menu.warn_old_trusted = lambda: None
        menu.warn_reverse_proxy = lambda: None
        menu.show_profile = lambda: []
        menu.systemd_properties = lambda unit, *names: (
            self.watchdog if unit == "fw-watchdog.timer" else timer if unit.endswith(".timer") else service)
        menu.explain_rules = lambda items: print("(правила простым языком)")
        menu.admin_address = lambda: ""
        menu.lan_allow_networks = lambda: []

        def fake_run(command, **kwargs):
            return subprocess.CompletedProcess(command, 0, stdout='{"nftables": []}', stderr="")
        self.patches = [mock.patch.object(menu.subprocess, "run", fake_run),
                        mock.patch.object(menu.shutil, "which", lambda name: "/usr/bin/" + name)]
        for patch in self.patches:
            patch.start()

    def tearDown(self):
        for patch in self.patches:
            patch.stop()
        self.tmp.cleanup()

    def status(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.menu.show_status()
        return out.getvalue()

    def test_active_watchdog_is_shown_and_keeps_status_green(self):
        text = self.status()
        self.assertIn("Сторож правил — активен", text)
        self.assertTrue(text.splitlines()[0].startswith("ИТОГ: ВСЁ В ПОРЯДКЕ"), text.splitlines()[0])

    def test_inactive_watchdog_is_a_remark(self):
        self.watchdog["ActiveState"] = "inactive"
        text = self.status()
        self.assertIn("Сторож правил — неактивен", text)
        self.assertIn("ЕСТЬ ЗАМЕЧАНИЯ", text.splitlines()[0])
        self.assertIn("fw-watchdog.timer", text)

    def test_missing_watchdog_asks_to_update(self):
        self.watchdog = {"LoadState": "not-found"}
        text = self.status()
        self.assertIn("Сторож правил — не установлен", text)
        self.assertIn("ЕСТЬ ЗАМЕЧАНИЯ", text.splitlines()[0])

    def test_unknown_state_prints_nothing(self):
        self.watchdog = {}
        self.assertNotIn("Сторож правил", self.status())

    def test_compact_status_hides_a_healthy_watchdog(self):
        compact = self.menu.compact_status(self.status())
        self.assertNotIn("Сторож правил", compact)


class WatchdogUninstall(unittest.TestCase):
    def test_uninstall_stops_and_restores_the_watchdog(self):
        text = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        stop = text.index('["systemctl", "disable", "--now", "fw-watchdog.timer"]')
        main = text.index('["systemctl", "disable", "--now", "fw-update.timer", "fw-update.service"]')
        self.assertLess(stop, main, "сторож останавливается раньше, чем удаляется таблица")
        self.assertIn("installed_files.extend(path for path in (EARLY_SERVICE_FILE, WATCHDOG_SERVICE_FILE, WATCHDOG_TIMER_FILE)", text)
        self.assertIn('("fw-update.service", "fw-update.timer", "fw-watchdog.timer", "fw-early.service")', text)

    def test_uninstall_stops_one_off_timers(self):
        # Находка 13: разовые таймеры (blocklist, откат, повтор) переживали удаление и запускали уже несуществующие файлы.
        text = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        main = text.index('["systemctl", "disable", "--now", "fw-update.timer", "fw-update.service"]')
        start = text.index("def uninstall():")
        for pattern in ("fw-blocklist-*.timer", "fw-rollback-*.timer", "fw-update-retry.timer"):
            position = text.find(pattern, start)
            self.assertNotEqual(position, -1, pattern)
            self.assertLess(position, main, pattern)


if __name__ == "__main__":
    unittest.main()

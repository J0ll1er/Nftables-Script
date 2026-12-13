"""Аудит 1.11.0: юниты systemd и установщик не должны ломаться от мелочей."""
import os
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
TEXT = (REPO / "fw-install.sh").read_text(encoding="utf-8")


def heredoc(marker):
    match = re.search(rf"<<'{marker}'\n(.*?)\n{marker}\n", TEXT, re.S)
    assert match, marker
    return match.group(1)


class ServiceUnit(unittest.TestCase):
    def test_broken_snapshot_does_not_block_the_update(self):
        # Находка 4: битый fw.nft в ExecStartPre без «-» навсегда останавливал обновление, которое его же и чинит.
        unit = heredoc("FW_SERVICE_FILE")
        line = next(l for l in unit.splitlines() if l.startswith("ExecStartPre="))
        self.assertTrue(line.startswith("ExecStartPre=-"), line)

    def test_hung_update_is_stopped(self):
        # Находка 9: oneshot по умолчанию без таймаута, зависший curl держал бы lock вечно.
        unit = heredoc("FW_SERVICE_FILE")
        self.assertRegex(unit, r"(?m)^TimeoutStartSec=\d+(min|s)$")


class Timeouts(unittest.TestCase):
    def test_every_sshd_query_has_a_timeout(self):
        # Находка 9: sshd -T без timeout мог повесить обновление.
        for name in ("update-fw.sh", "fw-menu"):
            for number, line in enumerate((ROOT / "build" / name).read_text(encoding="utf-8").splitlines(), 1):
                if re.search(r"\bsshd -T\b", line) and not line.lstrip().startswith("#"):
                    self.assertIn("timeout", line, f"{name}:{number}: {line}")


class MenuNetworks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader("fwmenu_hardening", str(ROOT / "build" / "fw-menu"))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        cls.menu = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.menu)

    def test_almost_everything_is_refused(self):
        for value in ("0.0.0.0/0", "::/0", "128.0.0.0/1", "0.0.0.0/3", "::/6"):
            with self.assertRaises(ValueError, msg=value):
                self.menu.parse_network(value)

    def test_rate_is_found_in_every_known_json_shape(self):
        # Находка 17: на другой версии nft форма JSON отличается, и статус писал «не больше None».
        limit = {"limit": {"rate": 20, "per": "minute", "burst": 5, "inv": True}}
        shapes = [
            {"meter": {"name": "ssh4", "stmt": limit}},
            {"meter": {"name": "ssh4", "stmt": [limit]}},
            {"meter": {"name": "ssh4", "stmt": {"stmts": [limit]}}},
            {"meter": {"name": "ssh4", "stmt": {"limit": {"rate": "20", "per": "minute"}}}},
        ]
        for shape in shapes:
            self.assertEqual(int(self.menu.rule_rate([shape])), 20, shape)

    def test_rate_without_a_number_is_none_not_a_crash(self):
        self.assertIsNone(self.menu.rule_rate([{"meter": {"name": "x", "stmt": {"limit": {}}}}]))
        self.assertIsNone(self.menu.rule_rate([{"counter": {"packets": 0, "bytes": 0}}]))

    def test_missing_rate_gets_a_plain_phrase(self):
        self.assertNotIn("None", self.menu.rate_phrase(None))
        self.assertIn("20", self.menu.rate_phrase(20))

    def configure(self, client, answers, ports=(22,)):
        from unittest import mock
        import contextlib
        import io
        with mock.patch.dict(os.environ, {}, clear=False) as env, \
                mock.patch.object(self.menu, "admin_address", return_value=client), \
                mock.patch.object(self.menu, "ssh_ports", return_value=list(ports)), \
                mock.patch("builtins.input", side_effect=answers), \
                contextlib.redirect_stdout(io.StringIO()):
            env.pop("SSH_CONNECTION", None)   # под sudo переменной нет
            return self.menu.configure_api()

    def test_api_on_the_ssh_port_must_include_the_current_admin_even_under_sudo(self):
        # Находка 7: без SSH_CONNECTION проверка «не отрезать себя» молча не выполнялась.
        with self.assertRaises(ValueError):
            self.configure("198.51.100.9", ["22", "203.0.113.0/24"])

    def test_api_on_the_ssh_port_with_the_admin_included_goes_on(self):
        from unittest import mock
        with mock.patch.object(self.menu, "write_text_atomic"), \
                mock.patch.object(self.menu, "DIRECTORY", Path(tempfile.mkdtemp())):
            self.configure("198.51.100.9", ["22", "198.51.100.0/24", "нет"])

    def test_ordinary_networks_are_accepted(self):
        for value in ("10.0.0.0/8", "192.0.2.1", "fc00::/7", "2001:db8::/32", "172.16.0.0/12"):
            self.menu.parse_network(value)


class InstallerWrapper(unittest.TestCase):
    def inner(self):
        first, rest = TEXT.split("\n", 1)
        self.assertEqual(first, "bash <<'INSTALL_FW'")
        body = rest[:rest.rindex("\nINSTALL_FW")]
        return body + "\n"

    def test_truncated_download_executes_nothing(self):
        # Находка 10: оборванная загрузка (curl | bash) выполняла бы половину установщика.
        import subprocess
        body = self.inner()
        lines = body.splitlines(True)
        for fraction in (0.02, 0.1, 0.3, 0.5, 0.8, 0.97):
            cut = "".join(lines[:int(len(lines) * fraction)])
            result = subprocess.run(["bash", "-n"], input=cut, text=True, capture_output=True)
            self.assertNotEqual(result.returncode, 0, f"обрезка на {fraction}: bash принял неполный установщик")

    def test_complete_installer_parses(self):
        import subprocess
        result = subprocess.run(["bash", "-n"], input=self.inner(), text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_everything_runs_from_the_final_call(self):
        body = self.inner().rstrip("\n").splitlines()
        self.assertEqual(body[-1], 'fw_install_main "$@"')
        self.assertEqual(body[-2], "}")


class EarlyUnit(unittest.TestCase):
    """Находка 8: правила поднимаются до сети, а не после network-online."""
    def unit(self):
        return heredoc("FW_EARLY_SERVICE_FILE")

    def test_unit_starts_before_the_network(self):
        unit = self.unit()
        for line in ("DefaultDependencies=no", "Before=network-pre.target", "Wants=network-pre.target",
                     "Type=oneshot", "RemainAfterExit=yes", "WantedBy=multi-user.target"):
            self.assertIn(line, unit)

    def test_hung_start_cannot_block_the_network_forever(self):
        # У oneshot по умолчанию таймаута нет: зависший nft держал бы network-pre.target вечно, на сервер не зайти.
        import re
        match = re.search(r"^TimeoutStartSec=(\d+)$", self.unit(), re.M)
        self.assertIsNotNone(match, "у fw-early нет TimeoutStartSec")
        self.assertTrue(60 <= int(match.group(1)) <= 300, match.group(1))

    def run_command(self, enabled=True, snapshot=True, rollback=False, loaded=False, bad=False):
        import shlex
        import subprocess
        unit = self.unit()
        line = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
        command = shlex.split(line[len("ExecStart="):].lstrip("-"))
        self.assertEqual(command[:2], ["/bin/sh", "-c"])
        script = command[2].replace("$$", "$")
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            fw = base / "fw"
            fw.mkdir()
            if snapshot:
                (fw / "fw.nft").write_text("rules\n")
            if rollback:
                (fw / (".rollback-" + ("a" * 32 if rollback is True else rollback))).mkdir()
            updater = fw / "update-fw.sh"
            updater.write_text('#!/bin/sh\necho "$*" >> %s/updater_calls\n' % base)
            updater.chmod(0o755)
            stubs = base / "stubs"
            stubs.mkdir()
            (stubs / "systemctl").write_text("#!/bin/sh\nexit %d\n" % (0 if enabled else 1))
            (stubs / "nft").write_text(
                "#!/bin/sh\necho \"$*\" >> %s/calls\n"
                "case \"$*\" in \"list chain inet fw input\") exit %d;; \"-c -f\"*) exit %d;; esac\nexit 0\n"
                % (base, 0 if loaded else 1, 1 if bad else 0))
            for stub in stubs.iterdir():
                stub.chmod(0o755)
            script = script.replace("/opt/fw", str(fw)).replace("/usr/sbin/nft", "nft")
            result = subprocess.run(["/bin/sh", "-c", script], capture_output=True, text=True,
                                    env={**os.environ, "PATH": f"{stubs}:{os.environ['PATH']}"}, timeout=30)
            calls = (base / "calls").read_text().splitlines() if (base / "calls").exists() else []
            self.last_stderr = result.stderr
            return result.returncode, calls

    def test_loads_the_confirmed_snapshot(self):
        code, calls = self.run_command()
        self.assertEqual(code, 0)
        self.assertTrue(any(c.startswith("-f ") for c in calls), calls)
        self.assertLess([i for i, c in enumerate(calls) if c.startswith("-c -f")][0],
                        [i for i, c in enumerate(calls) if c.startswith("-f ")][0])

    def test_saved_blocklist_is_loaded_after_the_snapshot_if_the_updater_knows_how(self):
        # Находка 14: снимок хранит список blocklist.de на момент полного обновления, кэш свежее.
        import subprocess
        unit = self.unit()
        line = next(l for l in unit.splitlines() if l.startswith("ExecStart="))
        self.assertIn("--blocklist-cache", line)
        self.assertRegex(line, r"grep -q -- --blocklist-cache /opt/fw/update-fw\.sh")

    def test_bad_snapshot_is_not_loaded_and_does_not_fail_the_boot(self):
        code, calls = self.run_command(bad=True)
        self.assertFalse(any(c.startswith("-f ") for c in calls), calls)

    def test_stray_rollback_name_does_not_block_the_early_load(self):
        code, calls = self.run_command(rollback="test")
        self.assertTrue(any(c.startswith("-f ") for c in calls), calls)

    def test_unfinished_apply_is_said_in_the_journal(self):
        self.run_command(rollback=True)
        self.assertIn("fw-early", self.last_stderr)
        self.assertIn("прошлый подтверждённый снимок", self.last_stderr)

    def test_bad_snapshot_is_said_in_the_journal_and_exits_cleanly(self):
        code, calls = self.run_command(bad=True)
        self.assertEqual(code, 0)
        self.assertIn("fw-early", self.last_stderr)

    def test_nothing_happens_when_manually_disabled(self):
        self.assertEqual(self.run_command(enabled=False)[1], [])

    def test_nothing_happens_without_a_snapshot(self):
        self.assertEqual(self.run_command(snapshot=False)[1], [])

    def test_unfinished_apply_loads_the_previous_confirmed_snapshot(self):
        # Н7: до подтверждения fw.nft прежний; после перезагрузки сервер не остаётся без правил.
        code, calls = self.run_command(rollback=True)
        self.assertEqual(code, 0)
        self.assertTrue(any(c.startswith("-f ") for c in calls), calls)

    def test_already_loaded_rules_are_not_reloaded(self):
        self.assertFalse(any(c.startswith("-f ") for c in self.run_command(loaded=True)[1]))

    def test_installer_installs_and_enables_it_on_both_paths(self):
        self.assertEqual(TEXT.count('install -m 0644 "$stage/fw-early.service" "$EARLY_SERVICE"'), 2)
        self.assertEqual(TEXT.count("systemctl enable fw-early.service </dev/null"), 2)

    def test_uninstall_removes_it(self):
        menu = (ROOT / "build" / "fw-menu").read_text(encoding="utf-8")
        self.assertIn("EARLY_SERVICE_FILE", menu)
        self.assertIn("fw-early.service", menu[menu.index("def uninstall():"):])


class PackageStep(unittest.TestCase):
    """Нода без доступа к зеркалам apt не должна мешать установке, если пакеты уже стоят."""
    def run_block(self, installed, update_ok=True):
        import subprocess
        start = TEXT.index("# Пакеты:")
        end = TEXT.index("python3 -I -c 'import sys; sys.exit(sys.version_info", start)
        block = TEXT[start:end]
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "dpkg").write_text('#!/bin/sh\ncase " %s " in *" $2 "*) exit 0;; esac\nexit 1\n' % " ".join(installed))
            (base / "apt-get").write_text(
                '#!/bin/sh\necho "$*" >> %s/apt_calls\ncase "$*" in *update*) exit %d;; esac\nexit 0\n'
                % (base, 0 if update_ok else 100))
            for name in ("dpkg", "apt-get"):
                (base / name).chmod(0o755)
            result = subprocess.run(["bash", "-eu", "-c", block], capture_output=True, text=True,
                                    env={**os.environ, "PATH": f"{base}:{os.environ['PATH']}"}, timeout=30)
            calls = (base / "apt_calls").read_text().splitlines() if (base / "apt_calls").exists() else []
            return result, calls

    ALL = ["ca-certificates", "curl", "nftables", "python3", "util-linux", "iproute2"]

    def test_everything_installed_means_apt_is_not_touched(self):
        result, calls = self.run_block(self.ALL)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(calls, [])

    def test_only_missing_packages_are_installed(self):
        result, calls = self.run_block([p for p in self.ALL if p != "iproute2"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(calls[-1].endswith("iproute2"), calls)
        self.assertNotIn("curl", calls[-1])

    def test_failed_update_does_not_stop_the_install(self):
        result, calls = self.run_block([], update_ok=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2, calls)

    def test_update_has_timeouts(self):
        result, calls = self.run_block([])
        self.assertIn("Acquire::http::Timeout", calls[0])


if __name__ == "__main__":
    unittest.main()

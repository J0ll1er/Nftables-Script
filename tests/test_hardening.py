"""Аудит 1.11.0: юниты systemd и установщик не должны ломаться от мелочей."""
import os
from pathlib import Path
import re
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
TEXT = (ROOT / "fw-install.sh").read_text(encoding="utf-8")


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


if __name__ == "__main__":
    unittest.main()

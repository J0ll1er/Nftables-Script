"""Поведенческие проверки обновлятора через run_updater.sh и заглушки."""
import os
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent.parent
REPO = ROOT.parent
MAJOR = int(subprocess.check_output(["bash", "-c", "echo ${BASH_VERSINFO[0]}"], text=True))


@unittest.skipIf(MAJOR < 4, "обновлятор использует Bash 4+ (${asn^^})")
class UpdaterLimits(unittest.TestCase):
    def run_case(self, name, **values):
        env = {**os.environ, **values}
        result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), name, "--dry"],
                                cwd=ROOT, env=env, text=True, capture_output=True, check=True)
        self.assertIn("код возврата: 0", result.stdout)
        return result.stdout + result.stderr, ROOT / "t" / name / "nft_snapshot"

    def test_lan_is_before_scanners_and_geo(self):
        _, snapshot = self.run_case("lan", TEST_LAN="10.0.0.0/8 fc00::/7",
                                    SCEN_LIST_CONTENT="10.2.0.0/16")
        rules = snapshot.read_text()
        self.assertIn("set lan4", rules)
        self.assertIn("set lan6", rules)
        self.assertLess(rules.index("@tr4 accept"), rules.index("@lan4 accept"))
        self.assertLess(rules.index("@lan4 accept"), rules.index("@sc4 counter drop"))
        self.assertLess(rules.index("@lan4 accept"), rules.index('"non-RU"'))
        self.assertNotIn("10.2.0.0/16", re.search(r"set sc4.*?\n  }", rules, re.S).group())

    def test_missing_lan_setting_is_empty(self):
        _, snapshot = self.run_case("default_lan", SCEN_LIST_CONTENT="11.2.0.0/16")
        rules = snapshot.read_text()
        self.assertNotIn("elements = {", re.search(r"set lan4.*?\n  }", rules, re.S).group())
        self.assertIn("11.2.0.0/16", re.search(r"set sc4.*?\n  }", rules, re.S).group())

    def test_same_line_count_but_ipv4_address_growth_uses_cache(self):
        output, snapshot = self.run_case("address_growth", TEST_CACHE_NAME="skipa_cidr.txt",
            TEST_CACHE_CONTENT="192.0.2.1", SCEN_LIST_CONTENT="198.51.100.0/24")
        self.assertIn("аномальный размер списка skipa_cidr.txt", output)
        self.assertIn("192.0.2.1", snapshot.read_text())

    def test_same_line_count_but_ipv6_address_growth_uses_cache(self):
        output, snapshot = self.run_case("address_growth_v6", TEST_CACHE_NAME="skipa_cidr.txt",
            TEST_CACHE_CONTENT="2001:db8:1::/64", SCEN_LIST_CONTENT="2001:db8::/48")
        self.assertIn("аномальный размер списка skipa_cidr.txt", output)
        self.assertIn("2001:db8:1::/64", snapshot.read_text())

    def test_external_broad_prefix_rejected(self):
        _, snapshot = self.run_case("broad_prefix", SCEN_LIST_CONTENT="198.0.0.0/7")
        self.assertNotIn("198.0.0.0/7", snapshot.read_text())

    def test_wide_scanner_prefix_up_to_slash8_is_kept(self):
        _, snapshot = self.run_case("wide_prefix", SCEN_LIST_CONTENT="198.0.0.0/8")
        self.assertIn("198.0.0.0/8", snapshot.read_text())

    def test_wide_network_is_skipped_alone_and_reported(self):
        output, snapshot = self.run_case("wide_skip", SCEN_LIST_CONTENT="198.0.0.0/7\n203.0.113.0/24")
        sets = re.search(r"set sc4.*?\n  }", snapshot.read_text(), re.S).group()
        self.assertNotIn("198.0.0.0/7", sets)
        self.assertIn("203.0.113.0/24", sets)
        self.assertIn("пропущено слишком широких сетей", output)
        pending = output.split("--- wide-pending:")[1].split("--- errors.log:")[0]
        self.assertIn("198.0.0.0/7", pending)
        self.assertIn("ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ", output)

    def test_approved_wide_network_is_blocked(self):
        output, snapshot = self.run_case("wide_ok", SCEN_LIST_CONTENT="198.0.0.0/7\n203.0.113.0/24",
                                         TEST_WIDE_OK="198.0.0.0/7")
        sets = re.search(r"set sc4.*?\n  }", snapshot.read_text(), re.S).group()
        self.assertIn("198.0.0.0/7", sets)
        self.assertNotIn("пропущено слишком широких сетей", output)
        self.assertIn("(нет)", output.split("--- wide-pending:")[1])

    def test_no_wide_networks_means_no_report(self):
        output, _ = self.run_case("wide_none", SCEN_LIST_CONTENT="203.0.113.0/24")
        self.assertIn("(нет)", output.split("--- wide-pending:")[1])

    def test_geo_growth_fails_before_rules_are_applied(self):
        _, snapshot = self.run_case("geo_growth")
        fw = snapshot.parent / "fw"
        (fw / "geo.count").write_text("100\n")
        env = {**os.environ, "STUB_DIR": str(snapshot.parent), "GEO_DAT": str(snapshot.parent / "geo.dat"),
               "PATH": str(snapshot.parent / "stubs") + os.pathsep + os.environ["PATH"]}
        result = subprocess.run([str(fw / "update-fw.sh")], env=env, text=True, capture_output=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("аномальное изменение числа RU IPv4", result.stderr)
        self.assertFalse((fw / "fw.nft").exists())

    def test_pending_mode_does_not_replace_committed_snapshot(self):
        _, snapshot = self.run_case("pending")
        fw = snapshot.parent / "fw"
        (fw / "fw.nft").write_text("old rules\n")
        env = {**os.environ, "FW_PENDING": "1", "STUB_DIR": str(snapshot.parent),
               "GEO_DAT": str(snapshot.parent / "geo.dat"),
               "PATH": str(snapshot.parent / "stubs") + os.pathsep + os.environ["PATH"]}
        result = subprocess.run([str(fw / "update-fw.sh")], env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fw / "fw.nft").read_text(), "old rules\n")
        self.assertTrue((fw / "fw.nft.pending").is_file())
        self.assertTrue((fw / "geo.count.pending").is_file())
        self.assertFalse((fw / "geo.count").exists())

    def test_empty_lan_disables_exception(self):
        _, snapshot = self.run_case("no_lan", TEST_LAN="", SCEN_LIST_CONTENT="11.2.0.0/16")
        rules = snapshot.read_text()
        self.assertIn("11.2.0.0/16", rules)
        self.assertNotIn("elements = {", re.search(r"set lan4.*?\n  }", rules, re.S).group())

    def test_anomalous_growth_uses_cache(self):
        output, snapshot = self.run_case("growth", TEST_CACHE_NAME="skipa_cidr.txt",
            TEST_CACHE_CONTENT="192.0.2.1", SCEN_LIST_CONTENT="\n".join(
                f"198.51.100.{2 * n + 1}" for n in range(10)))
        self.assertIn("аномальный размер списка skipa_cidr.txt", output)
        self.assertIn("192.0.2.1", snapshot.read_text())

    def test_anomalous_shrink_uses_cache(self):
        output, snapshot = self.run_case("shrink", TEST_CACHE_NAME="skipa_cidr.txt",
            TEST_CACHE_CONTENT="\n".join(f"192.0.2.{2 * n + 1}" for n in range(20)),
            SCEN_LIST_CONTENT="198.51.100.1")
        self.assertIn("аномальный размер списка skipa_cidr.txt", output)
        self.assertIn("192.0.2.1", snapshot.read_text())

    def test_ddns_name_in_trusted_does_not_stop_the_update(self):
        # Имя в trusted.txt раньше шло в ipaddress.ip_network и обрывало каждое обновление:
        # «не удалось проверить пересечения списков», правила замирали.
        output, snapshot = self.run_case("ddns_trusted", TEST_LAN="", TEST_TRUSTED="home.example.invalid",
            TEST_DDNS_CACHE="home.example.invalid 203.0.113.5", SCEN_LIST_CONTENT="203.0.113.0/24")
        self.assertNotIn("не удалось проверить пересечения", output)
        self.assertIn("удалено или обрезано сетей, пересекающихся с trusted/LAN_ALLOW", output)
        rules = snapshot.read_text()
        self.assertNotIn("203.0.113.0/24", re.search(r"set sc4.*?\n  }", rules, re.S).group())
        self.assertIn("203.0.113.5", re.search(r"set tr4.*?\n  }", rules, re.S).group())

    def test_garbage_in_trusted_still_stops_the_update(self):
        env = {**os.environ, "TEST_TRUSTED": "not_a_host!"}
        result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), "trusted_garbage", "--dry"],
                                cwd=ROOT, env=env, text=True, capture_output=True, check=True)
        self.assertIn("код возврата: 1", result.stdout)
        self.assertIn("trusted.txt и trusted.local.txt: «not_a_host!»", result.stdout + result.stderr)

    def test_too_wide_ru_network_is_rejected(self):
        # Подменённая база с тем же числом строк, но 0.0.0.0/1 внутри, отключила бы геофильтр.
        for wide in ("0.0.0.0/1 128.0.0.0/1", "::/1", "0.0.0.0/7", "2000::/15"):
            name = "wide_geo_" + re.sub(r"\W", "_", wide)
            env = {**os.environ, "TEST_GEO_WIDE": wide}
            result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), name, "--dry"],
                                    cwd=ROOT, env=env, text=True, capture_output=True, check=True)
            output = result.stdout + result.stderr
            self.assertIn("код возврата: 1", output, wide)
            self.assertIn("слишком широкую сеть", output, wide)

    def test_normal_ru_networks_still_pass(self):
        # Реальные блоки (/8…/24 для IPv4, /16 и уже для IPv6) границу не задевают.
        self.run_case("geo_boundary", TEST_GEO_WIDE="2.0.0.0/8")

    def test_trusted_overlap_is_removed(self):
        output, snapshot = self.run_case("trusted_overlap", TEST_LAN="",
            TEST_TRUSTED="203.0.113.5", SCEN_LIST_CONTENT="203.0.113.0/24")
        self.assertIn("удалено или обрезано сетей, пересекающихся с trusted/LAN_ALLOW", output)
        self.assertNotIn("203.0.113.0/24", snapshot.read_text())

    def test_old_scanner_cache_is_skipped(self):
        output, _ = self.run_case("old_scanner", SCEN_LISTS="down",
            TEST_CACHE_NAME="skipa_cidr.txt", TEST_CACHE_AGE_DAYS="20")
        self.assertIn("кэш skipa_cidr.txt старше 14 дней", output)
        self.assertIn("без него", output)

    def test_old_asn_cache_is_skipped(self):
        output, _ = self.run_case("old_asn", SCEN_RIPE="down", SCEN_IPVERSE="down",
            CACHE_ASN="1", TEST_ASN_CACHE_AGE_DAYS="20")
        self.assertIn("кэш asn_AS61280.cache старше 14 дней", output)
        self.assertIn("нет данных по AS61280", output)


    def test_verdict_ok_when_all_sources_answer(self):
        output, _ = self.run_case("verdict_ok")
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", output)
        self.assertNotIn("ЕСТЬ ЗАМЕЧАНИЯ", output)

    def test_verdict_warns_when_reserve_source_is_used(self):
        output, _ = self.run_case("verdict_warn", SCEN_RIPE="down")
        self.assertIn("ИТОГ: ЕСТЬ ЗАМЕЧАНИЯ", output)
        self.assertIn("RIPEstat недоступен", output)

    def test_verdict_error_when_geo_is_unavailable(self):
        env = {**os.environ, "SCEN_GEO": "down"}
        result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), "verdict_err", "--dry"],
                                cwd=ROOT, env=env, text=True, capture_output=True)
        self.assertIn("ИТОГ: ОШИБКА", result.stdout + result.stderr)
        self.assertNotIn("curl: (", result.stdout + result.stderr)

    def run_failing(self, name, **env):
        result = subprocess.run(["bash", str(ROOT / "tests/run_updater.sh"), name, "--dry"],
                                cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
        return result.stdout + result.stderr

    def test_trusted_zero_prefix_is_refused(self):
        # Находка 6: ручная правка trusted.txt на 0.0.0.0/0 открывала бы сервер всем.
        output = self.run_failing("trusted_zero", TEST_TRUSTED="0.0.0.0/0")
        self.assertIn("ИТОГ: ОШИБКА", output)
        self.assertIn("слишком широкая", output)

    def test_lan_allow_too_wide_is_refused(self):
        output = self.run_failing("lan_wide", TEST_LAN="::/0")
        self.assertIn("ИТОГ: ОШИБКА", output)
        self.assertIn("LAN_ALLOW: сеть «::/0» (запись 1) слишком широкая", output)

    def test_ordinary_corporate_network_in_trusted_is_fine(self):
        output, _ = self.run_case("trusted_slash8", TEST_TRUSTED="10.0.0.0/8")
        self.assertNotIn("ОШИБКА", output)

    def test_mapped_ipv4_in_trusted_is_not_lost(self):
        # Находка 16: ::ffff:a.b.c.d раньше пропадал из trusted без единого слова.
        output, snapshot = self.run_case("trusted_mapped", TEST_LAN="", TEST_TRUSTED="::ffff:203.0.113.5",
                                         SCEN_LIST_CONTENT="203.0.113.0/24")
        rules = snapshot.read_text()
        self.assertIn("203.0.113.5", re.search(r"set tr4.*?\n  }", rules, re.S).group())
        self.assertNotIn("203.0.113.0/24", re.search(r"set sc4.*?\n  }", rules, re.S).group())

    def test_mapped_ipv4_with_prefix_is_accepted_as_ipv4(self):
        output, _ = self.run_case("trusted_mapped_net", TEST_TRUSTED="::ffff:203.0.113.0/120")
        self.assertNotIn("ИТОГ: ОШИБКА", output)

    def test_trusted_overlap_is_info_not_warning(self):
        output, _ = self.run_case("overlap_info", TEST_LAN="", TEST_TRUSTED="203.0.113.5",
                                  SCEN_LIST_CONTENT="203.0.113.0/24")
        self.assertIn("INFO: из списков сканеров удалено или обрезано сетей", output)
        self.assertIn("ИТОГ: ВСЁ В ПОРЯДКЕ", output)

    def test_restart_rolls_back_before_normal_update(self):
        _, snapshot = self.run_case("restart_rollback")
        fw = snapshot.parent / "fw"
        token = "a" * 32
        (fw / (".rollback-" + token)).mkdir()
        (fw / "fw.nft.pending").write_text("pending rules\n")
        stub = snapshot.parent / "fw-menu-stub"
        stub.write_text("#!/bin/sh\nprintf '%s\n' \"$*\" >> \"$STUB_DIR/menu_calls\"\n"
                        "rm -rf \"$STUB_DIR/fw/.rollback-$2\"\n"
                        "rm -f \"$STUB_DIR/fw/fw.nft.pending\"\n")
        stub.chmod(0o755)
        script = fw / "update-fw.sh"
        script.write_text(script.read_text().replace("/usr/local/sbin/fw-menu", str(stub)))
        env = {**os.environ, "STUB_DIR": str(snapshot.parent),
               "GEO_DAT": str(snapshot.parent / "geo.dat"),
               "PATH": str(snapshot.parent / "stubs") + os.pathsep + os.environ["PATH"]}
        result = subprocess.run([str(script)], env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WARN: найдено неподтверждённое применение, откатываю", result.stderr)
        self.assertEqual((snapshot.parent / "menu_calls").read_text().strip(), "--rollback " + token)
        self.assertFalse((fw / "fw.nft.pending").exists())
        self.assertFalse((fw / (".rollback-" + token)).exists())
        self.assertTrue((fw / "fw.nft").is_file())

    def test_pending_update_does_not_start_recovery(self):
        _, snapshot = self.run_case("pending_recovery")
        fw = snapshot.parent / "fw"
        token = "b" * 32
        (fw / (".rollback-" + token)).mkdir()
        env = {**os.environ, "FW_PENDING": "1", "STUB_DIR": str(snapshot.parent),
               "GEO_DAT": str(snapshot.parent / "geo.dat"),
               "PATH": str(snapshot.parent / "stubs") + os.pathsep + os.environ["PATH"]}
        result = subprocess.run([str(fw / "update-fw.sh")], env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((fw / (".rollback-" + token)).is_dir())
        self.assertTrue((fw / "fw.nft.pending").is_file())

    def run_with_menu_stub(self, name, stub_body, dirs, drop_conf=(), extra_env=None, args=(), hold_lock=False):
        _, snapshot = self.run_case(name)
        fw = snapshot.parent / "fw"
        conf = fw / "fw.conf"
        conf.write_text("".join(line for line in conf.read_text().splitlines(True)
                                if not any(line.startswith(key + "=") for key in drop_conf)))
        for item in dirs:
            (fw / item).mkdir()
        stub = snapshot.parent / "fw-menu-stub"
        stub.write_text("#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$STUB_DIR/menu_calls\"\n" + stub_body)
        stub.chmod(0o755)
        script = fw / "update-fw.sh"
        script.write_text(script.read_text().replace("/usr/local/sbin/fw-menu", str(stub)))
        env = {**os.environ, "STUB_DIR": str(snapshot.parent),
               "GEO_DAT": str(snapshot.parent / "geo.dat"),
               "PATH": str(snapshot.parent / "stubs") + os.pathsep + os.environ["PATH"], **(extra_env or {})}
        if hold_lock:
            import fcntl
            (snapshot.parent / "stubs" / "flock").unlink()  # настоящий flock вместо заглушки
            (fw / ".apply.lock").touch()
            holder = os.open(fw / ".apply.lock", os.O_RDWR)
            fcntl.flock(holder, fcntl.LOCK_EX)
        try:
            result = subprocess.run([str(script), *args], env=env, text=True, capture_output=True, timeout=60)
        finally:
            if hold_lock:
                os.close(holder)
        return result, snapshot.parent / "menu_calls"

    def test_foreign_rollback_dir_name_is_ignored_not_looped_on(self):
        # Находка 5: каталог с чужим именем раньше гонял цикл отката бесконечно.
        result, calls = self.run_with_menu_stub("foreign_rollback", "exit 1\n", [".rollback-notatoken"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(calls.exists(), "меню не должно вызываться для чужого имени")

    def test_rollback_that_leaves_the_dir_stops_the_update(self):
        token = "c" * 32
        result, calls = self.run_with_menu_stub("stubborn_rollback", "exit 0\n", [".rollback-" + token])
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(calls.read_text().strip().count("--rollback"), 1, "повторять откат бесконечно нельзя")
        self.assertIn("остался", result.stderr)

    def test_missing_geo_settings_fall_back_to_defaults(self):
        # Находка 11: старый fw.conf без этих строк раньше обрывал обновление молча (set -u).
        result, _ = self.run_with_menu_stub("conf_defaults", "exit 0\n", [], drop_conf=("GEO_TAG", "MIN_RU"))
        self.assertEqual(result.returncode, 0, result.stderr)
        script = (ROOT / "build" / "update-fw.sh").read_text()
        self.assertIn('ZKEEN_URL="${ZKEEN_URL:-', script)

    def test_unexpected_stop_is_recorded_as_error(self):
        result, calls = self.run_with_menu_stub("conf_broken", "exit 0\n", [], drop_conf=("GEO_PORTS",))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((calls.parent / "fw" / "last-result").read_text().strip(), "error")

    def test_blocklist_refresh_never_rolls_back_a_pending_apply(self):
        # Находка 12: --blocklist, запущенный пока меню ждёт подтверждения, откатывал чужое применение.
        token = "e" * 32
        result, calls = self.run_with_menu_stub("bl_no_rollback", "exit 0\n", [".rollback-" + token],
                                                args=("--blocklist",))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(calls.exists(), "блоклист не должен вызывать откат")

    def test_blocklist_refresh_keeps_its_chain_when_apply_lock_is_busy(self):
        result, calls = self.run_with_menu_stub("bl_busy", "exit 0\n", [], args=("--blocklist",), hold_lock=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        armed = (calls.parent / "systemd_run_calls")
        self.assertTrue(armed.exists() and "--on-active=6h" in armed.read_text(), "цепочка таймеров оборвалась")

    def test_inherited_tmp_variable_is_never_deleted(self):
        # В окружении бывает TMP=/tmp: обработчик выхода не должен удалять то, что создал не он сам.
        import tempfile
        with tempfile.TemporaryDirectory() as keep:
            marker = Path(keep) / "marker"
            marker.write_text("x")
            self.run_with_menu_stub("inherited_tmp", "exit 0\n", [], drop_conf=("GEO_PORTS",),
                                    extra_env={"TMP": keep})
            self.assertTrue(marker.exists(), "каталог из унаследованного TMP удалён")

    def run_dropin(self, names):
        import tempfile
        script = (REPO / "fw-install.sh").read_text()
        line = next(l for l in script.splitlines() if l.startswith("ExecStartPost="))
        command = line[len("ExecStartPost=-/bin/sh -c '"):].rsplit("'", 1)[0].replace("$$", "$")
        with tempfile.TemporaryDirectory() as tmp:
            fw = Path(tmp) / "fw"
            fw.mkdir()
            for name in names:
                (fw / name).mkdir()
            stub = Path(tmp) / "menu"
            stub.write_text("#!/bin/sh\necho \"$*\" >> " + tmp + "/calls\n")
            stub.chmod(0o755)
            command = command.replace("/opt/fw", str(fw)).replace("/usr/local/sbin/fw-menu", str(stub))
            subprocess.run(["sh", "-c", command], capture_output=True, text=True, timeout=30)
            calls = Path(tmp) / "calls"
            return calls.read_text().split() if calls.exists() else []

    def test_dropin_skips_foreign_rollback_names(self):
        self.assertEqual(self.run_dropin([".rollback-notatoken", ".rollback-" + "G" * 32]), [])

    def test_dropin_rolls_back_real_token(self):
        self.assertEqual(self.run_dropin([".rollback-" + "d" * 32]), ["--rollback", "d" * 32])

    def test_nftables_dropin_rolls_back_before_loading_rules(self):
        script = (REPO / "fw-install.sh").read_text()
        line = next(line for line in script.splitlines() if line.startswith("ExecStartPost="))
        self.assertLess(line.index("fw-menu --rollback"), line.index("/usr/sbin/nft -f"))
        self.assertNotIn("fw.nft.pending", line)

class InstallerAsn(unittest.TestCase):
    def test_upgrade_does_not_offer_default_asn(self):
        script = (REPO / "fw-install.sh").read_text()
        upgrade = script.split("if [ \"$mode\" = upgrade ]; then", 1)[1].split(
            "# ----------------------------------------------------------- новая установка", 1)[0]
        self.assertNotIn("Добавить штатный набор", upgrade)
        self.assertNotIn('"$DEFAULT_ASN" >> "$FW/asn.txt"', upgrade)

    def test_upgrade_does_not_add_lan_allow(self):
        script = (REPO / "fw-install.sh").read_text()
        upgrade = script.split('if [ "$mode" = upgrade ]; then', 1)[1].split(
            "# ----------------------------------------------------------- новая установка", 1)[0]
        self.assertNotIn('echo \'LAN_ALLOW=', upgrade)
        self.assertIn('LAN_ALLOW выключен.', upgrade)

    def test_new_install_offers_only_server_subnet(self):
        script = (REPO / "fw-install.sh").read_text()
        install = script.split("# ----------------------------------------------------------- новая установка", 1)[1]
        self.assertIn('ip -4 route get 1.1.1.1', install)
        self.assertIn('case "$enable_lan" in да|Да|ДА|yes|Yes|YES|y|Y|1) lan_default=$lan_candidate ;; esac', install)
        self.assertIn('printf \'LAN_ALLOW="%s"\\n\' "$lan_default"', install)

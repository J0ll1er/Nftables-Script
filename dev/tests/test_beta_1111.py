"""1.11.1: мусор вместо имени владельца, миллисекунды в сроке записи, подпись про SSH, хук prerouting для Docker."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tempfile
import time
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
LOADER = importlib.machinery.SourceFileLoader("fwmenu_1111", str(ROOT / "build" / "fw-menu"))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)

SET_TEXT = """table inet fw {
	set bs4 {
		type ipv4_addr . inet_service
		elements = { 198.51.100.7 . 22 counter packets 4 bytes 240 expires 6d23h59m1s }
	}
}
"""


def whois(*pairs):
    return json.dumps({"data": {"records": [[{"key": key, "value": value} for key, value in pairs]]}})


def ripe(holder, asn):
    return json.dumps({"data": {"asns": [{"asn": asn, "holder": holder}]}})


class Base(unittest.TestCase):
    def setUp(self):
        self.menu = importlib.util.module_from_spec(SPEC)
        LOADER.exec_module(self.menu)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.menu.DIRECTORY = self.dir
        self.menu.LOCAL_CONFIG = self.dir / "local.conf"


class Duration(Base):
    def test_milliseconds_are_understood(self):
        self.assertEqual(self.menu.parse_duration("4m31s123ms"), 271)
        self.assertEqual(self.menu.parse_duration("123ms"), 0)
        self.assertEqual(self.menu.parse_duration("6d23h59m1s999ms"), 604741)

    def test_old_forms_still_work(self):
        self.assertEqual(self.menu.parse_duration("6d23h59m1s"), 604741)
        self.assertEqual(self.menu.parse_duration("259197s"), 259197)
        self.assertEqual(self.menu.parse_duration("1m5s"), 65)
        self.assertEqual(self.menu.parse_duration("1d"), 86400)

    def test_garbage_is_still_none(self):
        for text in ("скоро", "", "5mm", "ms", "12"):
            self.assertIsNone(self.menu.parse_duration(text), text)

    def test_age_of_a_row_with_milliseconds(self):
        text = "198.51.100.7 . 22 counter packets 4 bytes 240 timeout 7d expires 6d23h59m1s500ms"
        ages = self.menu.parse_hit_ages(text)
        self.assertEqual(ages, {"198.51.100.7": self.menu.HIT_TTL - 604741})


class JunkOwner(Base):
    TOKEN = "-----BEGIN TOKEN-----0583"

    def test_junk_description_falls_back_to_netname(self):
        text = whois(("descr", self.TOKEN), ("netname", "NL-MODAT-20050118"), ("country", "CA"))
        self.assertEqual(self.menu.parse_whois_owner(text), ("NL-MODAT-20050118", "CA"))

    def test_only_junk_gives_empty_name_but_keeps_country(self):
        self.assertEqual(self.menu.parse_whois_owner(whois(("descr", self.TOKEN), ("country", "CA"))), ("", "CA"))

    def test_hex_and_key_like_strings_are_junk(self):
        for value in ("0583a1b2c3d4e5f60718", "QWxhZGRpbjpvcGVuIHNlc2FtZVRva2VuMTIzNDU2Nzg5MA=="):
            self.assertTrue(self.menu.junk_name(value), value)

    def test_normal_names_are_not_junk(self):
        for value in ("Modat B.V.", "Hetzner Online GmbH", "MICROSOFT-CORP-MSN-AS-BLOCK", "ООО Ромашка", "AS-CHOOPA",
                      "NL-MODAT-20050118", "AMAZON-EC2-NORTHAMERICA-BLOCK-1234", "z" * 31):
            self.assertFalse(self.menu.junk_name(value), value)

    def test_normal_description_wins_as_before(self):
        text = whois(("descr", "Modat B.V."), ("netname", "NL-MODAT-20050118"), ("country", "NL"))
        self.assertEqual(self.menu.parse_whois_owner(text), ("Modat B.V.", "NL"))

    def test_street_address_is_still_skipped(self):
        text = whois(("descr", "11 Hanbury St"), ("netname", "EXAMPLE-NET"), ("country", "GB"))
        self.assertEqual(self.menu.parse_whois_owner(text), ("EXAMPLE-NET", "GB"))

    def stub_network(self, whois_text):
        self.menu.fetch_ripe = lambda address: ripe("MODAT-01 Modat B.V.", 209334)
        self.menu.fetch_whois = lambda address: whois_text
        self.menu.fetch_rdap = lambda address: ""

    def test_lookup_never_shows_the_token(self):
        self.stub_network(whois(("descr", self.TOKEN), ("netname", "NL-MODAT-20050118"), ("country", "CA")))
        owner = self.menu.lookup_owner("85.217.149.22")
        self.assertNotIn("TOKEN", owner)
        self.assertNotIn("-----", owner)
        self.assertIn("Modat", owner)
        self.assertIn("AS209334", owner)

    def test_lookup_with_only_junk_uses_the_as_holder(self):
        self.stub_network(whois(("descr", self.TOKEN), ("country", "CA")))
        owner = self.menu.lookup_owner("85.217.149.22")
        self.assertNotIn("TOKEN", owner)
        self.assertIn("Modat", owner)

    def test_old_cache_entry_with_junk_is_asked_again(self):
        now = int(time.time())
        cache = {"85.217.149.22": [self.TOKEN + "…, CA, AS209334", now - 3600],
                 "8.8.8.8": ["Google LLC, US, AS15169", now - 3600]}
        (self.dir / self.menu.OWNER_CACHE_FILE).write_text(json.dumps(cache), encoding="utf-8")
        self.stub_network(whois(("descr", self.TOKEN), ("netname", "NL-MODAT-20050118"), ("country", "CA")))
        owner = self.menu.lookup_owner("85.217.149.22")
        self.assertNotIn("TOKEN", owner)
        saved = json.loads((self.dir / self.menu.OWNER_CACHE_FILE).read_text(encoding="utf-8"))
        self.assertNotIn("TOKEN", saved["85.217.149.22"][0])
        self.assertEqual(saved["8.8.8.8"][0], "Google LLC, US, AS15169")

    def test_good_cache_entry_is_not_asked_again(self):
        now = int(time.time())
        (self.dir / self.menu.OWNER_CACHE_FILE).write_text(
            json.dumps({"8.8.8.8": ["Google LLC, US, AS15169", now - 3600]}), encoding="utf-8")

        def boom(address):
            raise AssertionError("сеть не нужна")
        self.menu.fetch_ripe = self.menu.fetch_whois = self.menu.fetch_rdap = boom
        self.assertEqual(self.menu.lookup_owner("8.8.8.8"), "Google LLC, US, AS15169")


class SshCaption(Base):
    def screen(self, outputs):
        self.menu.lookup_owner = lambda address: ""
        self.menu.screen_columns = lambda: 140
        self.menu.show_ssh_attempts = lambda say: False
        self.menu.probe_output = lambda *command, **_: outputs.get(command[-1], "")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.menu.show_hits()
        return " ".join(out.getvalue().split())

    def test_caption_says_no_country_filter_on_ssh(self):
        text = self.screen({"ss4": SET_TEXT.replace("bs4", "ss4")})
        self.assertIn("порт SSH файрвол по странам не фильтрует", text)
        self.assertNotIn("порт SSH файрвол не фильтрует", text)
        self.assertNotIn("отсекаются", text)

    def test_caption_mentions_blocklist_when_it_is_on(self):
        text = self.screen({"ss4": SET_TEXT.replace("bs4", "ss4"), "bs4": SET_TEXT})
        self.assertIn("порт SSH файрвол по странам не фильтрует", text)
        self.assertIn("Адреса из списка blocklist.de на SSH отсекаются", text)


class PreroutingHook(Base):
    def profile(self, published, hook):
        self.menu.collect_profile = lambda: {"published": published, "entries": [], "suggested": set()}
        self.menu.configured_ports = lambda: (set(), set(), hook)

    def ask(self, answer):
        out = io.StringIO()
        with mock.patch("builtins.input", return_value=answer) as typed, contextlib.redirect_stdout(out):
            result = self.menu.ask_prerouting_hook()
        return result, typed.called, out.getvalue()

    def test_no_question_without_published_ports(self):
        self.profile([], "input")
        result, asked, _ = self.ask("да")
        self.assertFalse(result)
        self.assertFalse(asked)

    def test_no_question_when_hook_is_already_prerouting(self):
        self.profile([8443], "prerouting")
        self.assertFalse(self.ask("да")[1])

    def test_question_names_the_ports_and_yes_agrees(self):
        self.profile([8443, 9443], "input")
        result, asked, text = self.ask("Да")
        self.assertTrue(result)
        self.assertTrue(asked)
        self.assertIn("8443, 9443", text)

    def test_enter_or_no_keeps_input(self):
        self.profile([8443], "input")
        self.assertFalse(self.ask("")[0])
        self.assertFalse(self.ask("нет")[0])

    def test_broken_probe_does_not_stop_applying(self):
        def broken():
            raise OSError("docker не отвечает")
        self.menu.collect_profile = broken
        result, asked, _ = self.ask("да")
        self.assertFalse(result)
        self.assertFalse(asked)

    def bash_hook(self):
        script = 'source "$1/fw.conf"; [ -f "$1/local.conf" ] && source "$1/local.conf"; echo "${HOOK:-input}"'
        return subprocess.run(["bash", "-c", script, "x", str(self.dir)], text=True, capture_output=True).stdout.strip()

    def test_saved_hook_is_read_after_fw_conf(self):
        (self.dir / "fw.conf").write_text('HOOK="input"\n', encoding="utf-8")
        self.assertEqual(self.bash_hook(), "input")
        self.menu.save_hook("prerouting")
        self.assertEqual(self.bash_hook(), "prerouting")

    def test_save_keeps_other_settings_and_does_not_duplicate(self):
        api = "# BEGIN FW-MENU API\nAPI_PORTS='2222'\nAPI_ALLOW='203.0.113.5'\n# END FW-MENU API\n"
        (self.dir / "local.conf").write_text(api, encoding="utf-8")
        self.menu.save_hook("prerouting")
        self.menu.save_hook("prerouting")
        text = (self.dir / "local.conf").read_text(encoding="utf-8")
        self.assertIn(api, text)
        self.assertEqual(text.count("# BEGIN FW-MENU HOOK"), 1)
        self.assertEqual(text.count("HOOK=prerouting"), 1)

    def test_broken_markers_are_refused(self):
        (self.dir / "local.conf").write_text("# BEGIN FW-MENU HOOK\nHOOK=input\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.menu.save_hook("prerouting")

    def test_rollback_restores_the_old_local_conf(self):
        original = "# BEGIN FW-MENU API\nAPI_PORTS='2222'\nAPI_ALLOW='203.0.113.5'\n# END FW-MENU API\n"
        (self.dir / "local.conf").write_text(original, encoding="utf-8")
        state = self.dir / "state"
        self.menu.save_settings(state)
        self.menu.save_hook("prerouting")
        self.assertNotEqual((self.dir / "local.conf").read_text(encoding="utf-8"), original)
        with contextlib.redirect_stdout(io.StringIO()):
            self.menu.restore_settings(state)
        self.assertEqual((self.dir / "local.conf").read_text(encoding="utf-8"), original)

    def test_hook_is_written_after_the_snapshot_and_only_after_the_yes(self):
        source = LOADER.get_data(str(ROOT / "build" / "fw-menu")).decode("utf-8")
        body = source[source.index("def apply_rules"):source.index("def remove_rules")]
        self.assertLess(body.index("use_prerouting = ask_prerouting_hook()"), body.index("Применить правила и включить"))
        self.assertLess(body.index('save_settings(state / "settings")'), body.index('save_hook("prerouting")'))
        self.assertLess(body.index('save_hook("prerouting")'), body.index('str(DIRECTORY / "update-fw.sh")'))

    def test_the_old_manual_advice_is_gone(self):
        self.profile([8443], "input")
        findings = self.menu.profile_findings({"published": [8443], "suggested": set(), "entries": [],
                                               "listening": set(), "profile": "x"}, set(), set(), "input")
        text = " ".join(findings)
        self.assertIn("опубликованы из контейнера", text)
        self.assertNotIn("Добавь строку HOOK=prerouting", text)
        self.assertIn("предложит переключить хук", text)


if __name__ == "__main__":
    unittest.main()

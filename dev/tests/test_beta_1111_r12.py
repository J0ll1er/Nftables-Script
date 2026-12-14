"""1.11.1, день 12: дыры из прогона агента (::ffff: мимо порога ширины, широкая сеть съедает вложенные сканеры,
extra.txt без порога, имя файла в ошибке ширины trusted/LAN_ALLOW)."""
import os
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent.parent
ID = "07cee7ac810c9d222fbebddff8c1d1b8"


def run_updater(name, dry=False, **env):
    command = ["bash", str(ROOT / "tests/run_updater.sh"), name] + (["--dry"] if dry else [])
    result = subprocess.run(command, cwd=ROOT, env={**os.environ, **env}, text=True, capture_output=True)
    return result.stdout + result.stderr


def sc4(name):
    text = (ROOT / "t" / name / "fw" / "fw.nft").read_text(encoding="utf-8")
    match = re.search(r"set sc4 \{[^}]*?elements = \{ ([^}]*) \}", text, re.S)
    return set(match.group(1).replace(" ", "").split(",")) if match else set()


class MappedPrefixes(unittest.TestCase):
    def test_mapped_wide_prefix_from_a_list_does_not_become_ipv4_half(self):
        for index, value in enumerate(("::ffff:0:0/97", "::ffff:c000:0/99", "::ffff:0:0/96")):
            run_updater(f"r12_map{index}", TEST_SOURCES=f"gist:sngvy/{ID}/b.txt", SCEN_LIST_CONTENT=value)
            elements = sc4(f"r12_map{index}")
            wide = [item for item in elements if "/" in item and int(item.split("/")[1]) < 8]
            self.assertEqual(wide, [], value)

    def test_mapped_small_prefix_still_works(self):
        run_updater("r12_map9", TEST_SOURCES=f"gist:sngvy/{ID}/b.txt", SCEN_LIST_CONTENT="::ffff:198.51.100.0/120")
        self.assertIn("198.51.100.0/24", sc4("r12_map9"))


class ExtraTxtWidth(unittest.TestCase):
    def test_wide_extra_goes_to_wide_pending(self):
        out = run_updater("r12_wide1", TEST_EXTRA="64.0.0.0/2")
        self.assertNotIn("64.0.0.0/2", sc4("r12_wide1"))
        pending = (ROOT / "t" / "r12_wide1" / "fw" / "wide-pending.txt").read_text()
        self.assertIn("64.0.0.0/2", pending)
        self.assertIn("extra.txt", pending)
        self.assertIn("ИТОГ", out)

    def test_normal_extra_is_kept(self):
        run_updater("r12_wide2", TEST_EXTRA="203.0.113.0/24")
        self.assertIn("203.0.113.0/24", sc4("r12_wide2"))

    def test_mapped_wide_extra_goes_to_wide_pending(self):
        run_updater("r12_wide3", TEST_EXTRA="::ffff:4000:0/98")
        self.assertNotIn("64.0.0.0/2", sc4("r12_wide3"))


class OverlapKeepsNested(unittest.TestCase):
    def test_wide_net_with_trusted_inside_keeps_the_rest(self):
        # 64.0.0.0/8 содержит trusted 64.1.2.3: вырезается только он сам, соседи и вложенные записи остаются
        run_updater("r12_ov1", TEST_TRUSTED="64.1.2.3", TEST_EXTRA="64.0.0.0/8\n64.200.0.0/24", TEST_CONF_APPEND="MAX_SOURCE_V4=100000000")
        import ipaddress
        nets = [ipaddress.ip_network(item) for item in sc4("r12_ov1") if item[0].isdigit()]
        self.assertNotIn(ipaddress.ip_network("64.0.0.0/8"), nets)
        self.assertFalse(any(ipaddress.ip_address("64.1.2.3") in net for net in nets))
        self.assertTrue(any(ipaddress.ip_address("64.1.2.4") in net for net in nets))
        self.assertTrue(any(ipaddress.ip_address("64.200.0.9") in net for net in nets))

    def test_small_net_with_trusted_is_dropped_like_before(self):
        out = run_updater("r12_ov2", TEST_TRUSTED="203.0.113.5", TEST_EXTRA="203.0.113.0/24")
        self.assertNotIn("203.0.113.0/24", sc4("r12_ov2"))
        self.assertIn("удалено или обрезано сетей", out)


class WidthMessages(unittest.TestCase):
    def test_lan_allow_wide_names_the_file(self):
        out = run_updater("r12_lan", dry=True, TEST_LAN="10.0.0.0/3")
        self.assertIn("LAN_ALLOW: сеть «", out)
        self.assertIn("слишком широкая", out)

    def test_trusted_wide_names_the_file(self):
        out = run_updater("r12_tr", dry=True, TEST_TRUSTED="2000::/3")
        self.assertIn("trusted.txt и trusted.local.txt: сеть «", out)


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Tests for build.py, with shortened copies of the real sources from 2 January 2027. Uses no network."""
import copy
import json
import pathlib
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import build

HERE = pathlib.Path(__file__).resolve().parent
NOW = datetime(2027, 1, 2, 10, tzinfo=timezone.utc)
COPIES = {"iOS": "ios.json", "macOS": "macos.json", "CISA": "cisa.json"}
OVERRIDE = {"safe": {"iOS": {"27": "27.3.1"}}, "noFixYet": False, "attackSites": []}


class SafetyFile(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / "safety").mkdir()
        self.sources = {name: json.loads((HERE / "fixtures" / file).read_text()) for name, file in COPIES.items()}
        self.apple = (HERE / "fixtures/apple.xml").read_bytes()
        self.override(OVERRIDE)

    def override(self, value):
        text = value if isinstance(value, str) else json.dumps(value)
        (self.root / "safety/override.json").write_text(text)

    def run_job(self, now=NOW, broken=()):
        def get(url):
            name = next(name for name, known in build.SOURCES.items() if known == url)
            if name in broken:
                raise OSError("no answer")
            return copy.deepcopy(self.sources[name])

        def get_feed(_):
            if build.APPLE in broken:
                raise OSError("no answer")
            return self.apple
        self.problems = build.run(self.root, now, get, get_feed)
        return self.published()

    def published(self):
        return json.loads((self.root / "safety.json").read_text())

    def line(self, platform, major):
        return next(line for line in self.published()["lines"]
                    if (line["platform"], line["major"]) == (platform, major))

    def feed(self, platform, major):
        return next(line for line in self.sources[platform]["OSVersions"] if line["OSVersion"].endswith(str(major)))

    def release(self, platform, major, version, exploited=(), fixed=()):
        entry = {"ProductVersion": version, "ReleaseDate": "2027-01-02T00:00:00Z",
                 "ActivelyExploitedCVEs": list(exploited), "CVEs": {name: {} for name in fixed}}
        self.feed(platform, major)["SecurityReleases"].insert(0, entry)
        self.feed(platform, major)["Latest"] = entry

    def test_the_real_sources(self):
        self.assertEqual(self.run_job(), {
            "format": 1, "made": "2027-01-02T10:00:00Z",
            "lines": [
                {"platform": "iOS", "major": 27, "newest": "27.3.1", "newestPosted": "2026-12-21",
                 "safe": "27.3.1", "underAttack": True},
                {"platform": "macOS", "major": 26, "newest": "26.7.5", "newestPosted": "2026-12-21",
                 "safe": "26.7.3", "underAttack": True},
                {"platform": "macOS", "major": 27, "newest": "27.3.1", "newestPosted": "2026-12-21",
                 "safe": "27.3", "underAttack": True}],
            "noFixYet": False, "attackSites": []})
        self.assertEqual(self.problems, [])

    def test_versions_compare_in_order(self):
        order = ["27.0", "27.0.1", "27.3", "27.3.1", "27.3.1 (a)", "27.3.1 (b)", "27.3.2", "27.10"]
        self.assertEqual(sorted(reversed(order), key=build.parse), order)
        for wrong in ("27", "27.3.1a", "27.3 beta", "", None, 27.3):
            with self.assertRaises(build.Wrong):
                build.parse(wrong)
        self.assertEqual([build.tidy(v) for v in ("27", "27.3.1(A)")], ["27.0", "27.3.1 (a)"])

    def test_a_quiet_update_does_not_raise_safe(self):
        self.release("iOS", 27, "27.4")
        self.run_job()
        self.assertEqual((self.line("iOS", 27)["newest"], self.line("iOS", 27)["safe"]), ("27.4", "27.3.1"))

    def test_a_hole_marked_by_sofa_or_by_cisa_raises_safe(self):
        self.release("iOS", 27, "27.4", exploited=["CVE-2027-10001"])
        self.release("macOS", 27, "27.4", fixed=["CVE-2027-10002"])
        self.sources["CISA"]["vulnerabilities"].append({"cveID": "CVE-2027-10002"})
        self.run_job()
        self.assertEqual((self.line("iOS", 27)["safe"], self.line("macOS", 27)["safe"]), ("27.4", "27.4"))

    def apple_lists(self, *titles):
        items = "".join(f"<item><title>{title}</title><link>https://developer.apple.com/news/releases/r/</link>"
                        "<pubDate>Sat, 02 Jan 2027 10:00:00 PST</pubDate></item>" for title in titles)
        self.apple = self.apple.replace(b"<item>", items.encode() + b"<item>", 1)

    def test_apples_feed_raises_newest_when_sofa_is_late(self):
        # Betas, release candidates, iPad versions, letters and lines nobody else knows don't count.
        self.apple_lists("iOS 27.3.2 (24C200)", "iOS 27.4 beta 2 (24D5040a)", "macOS 27.4 RC (26D60)",
                         "iPadOS 27.5 (24E1)", "macOS 27.3.1 (a) (26C91a)", "iOS 29 (26A1)")
        now = NOW + timedelta(days=1)
        lines = self.run_job(now)["lines"]
        self.assertEqual(self.line("iOS", 27), {"platform": "iOS", "major": 27, "newest": "27.3.2",
                         "newestPosted": "2027-01-02", "safe": "27.3.1", "underAttack": True})
        self.assertEqual((self.line("macOS", 27)["newest"], len(lines)), ("27.3.1", 3))
        # Apple's feed missing the next day: the newest stays.
        self.assertEqual(self.run_job(now, broken=[build.APPLE])["lines"], lines)
        # Withdrawn by Apple: it goes again.
        self.apple = (HERE / "fixtures/apple.xml").read_bytes()
        self.run_job(now)
        self.assertEqual(self.line("iOS", 27)["newest"], "27.3.1")
        self.assertEqual(self.problems, [])

    def test_apples_feed_of_another_shape_counts_as_missing(self):
        first = self.run_job()
        for wrong in (b"", b"<html></html>", b"<rss><channel></channel></rss>",
                      b"<!DOCTYPE x><rss/>", self.apple.replace(b"2026", b"2028")):
            self.apple = wrong
            self.assertEqual(self.run_job(), first)
            self.assertNotEqual(json.loads((self.root / "safety/state.json").read_text())[build.APPLE], None)

    def test_safe_never_goes_down(self):
        self.release("iOS", 27, "27.4", exploited=["CVE-2027-10001"])
        self.run_job()
        self.feed("iOS", 27)["SecurityReleases"][0]["ActivelyExploitedCVEs"] = []
        self.override({**OVERRIDE, "safe": {}})
        self.run_job()
        self.assertEqual(self.line("iOS", 27)["safe"], "27.4")
        self.assertTrue(self.line("iOS", 27)["underAttack"])

    def test_a_withdrawn_update_keeps_the_file_whole(self):
        self.release("iOS", 27, "27.4", exploited=["CVE-2027-10001"])
        before = self.run_job()["lines"]
        self.setUp_sources_again()
        self.assertEqual(self.run_job()["lines"], before)
        self.assertEqual(len(self.problems), 1)

    def setUp_sources_again(self):
        self.sources["iOS"] = json.loads((HERE / "fixtures/ios.json").read_text())

    def test_an_update_for_some_ipads_only_is_left_out(self):
        line = self.feed("iOS", 27)
        line["SecurityReleases"].insert(0, {"ProductVersion": "27.4", "ActivelyExploitedCVEs": ["CVE-2027-10001"],
                                            "CVEs": {}, "ReleaseDate": "2027-01-02T00:00:00Z"})
        self.run_job()
        self.assertEqual((self.line("iOS", 27)["newest"], self.line("iOS", 27)["safe"]), ("27.3.1", "27.3.1"))

    def test_a_new_line_is_added_by_itself(self):
        self.sources["iOS"]["OSVersions"].insert(0, {"OSVersion": "28", "SecurityReleases": []})
        self.release("iOS", 28, "28")
        self.run_job()
        self.assertEqual(self.line("iOS", 28), {"platform": "iOS", "major": 28, "newest": "28.0",
                         "newestPosted": "2027-01-02", "safe": "28.0", "underAttack": False})
        self.assertEqual(self.line("iOS", 27)["safe"], "27.3.1")

    def test_one_source_missing_keeps_its_values(self):
        first = self.run_job()
        self.release("macOS", 27, "27.4", exploited=["CVE-2027-10001"])
        later = NOW + timedelta(days=1)
        self.run_job(later, broken=["iOS", "CISA"])
        self.assertEqual(self.line("iOS", 27), first["lines"][0])
        self.assertEqual(self.line("macOS", 27)["safe"], "27.4")
        # The iPhone versions are a day old, and the file says so.
        self.assertEqual(self.published()["made"], "2027-01-02T10:00:00Z")
        self.assertEqual(self.problems, [])

    def test_three_days_without_a_source_is_an_alarm(self):
        self.run_job()
        for name in [*COPIES, build.APPLE]:
            self.run_job(NOW + timedelta(days=2, hours=23), broken=[name])
            self.assertEqual(self.problems, [], name)
            self.run_job(NOW + timedelta(days=3), broken=[name])
            self.assertEqual(len(self.problems), 1, name)
            self.run_job()

    def test_a_source_of_another_shape_counts_as_missing(self):
        first = self.run_job()
        future = copy.deepcopy(self.sources["iOS"])
        future["OSVersions"][0]["Latest"]["ReleaseDate"] = "2028-01-01T00:00:00Z"
        for wrong in ({}, [], {"OSVersions": []}, {"OSVersions": [{"OSVersion": "27"}]}, "<html>", None, future):
            self.sources["iOS"] = wrong
            self.assertEqual(self.run_job(NOW + timedelta(days=1))["lines"], first["lines"])
        self.setUp_sources_again()
        self.sources["CISA"] = {"vulnerabilities": []}
        self.assertEqual(self.run_job()["lines"], first["lines"])

    def test_nothing_is_published_before_the_versions_were_read(self):
        with self.assertRaises(build.Wrong):
            self.run_job(broken=["iOS"])
        self.assertFalse((self.root / "safety.json").exists())

    def test_the_override_raises_and_carries_its_other_values(self):
        self.override({"safe": {"macOS": {"26": "26.7.4"}}, "noFixYet": True,
                       "attackSites": ["b.attack-site.com", "attack-site.com", "attack-site.com"]})
        self.run_job()
        self.assertEqual(self.line("macOS", 26)["safe"], "26.7.4")
        self.assertTrue(self.published()["noFixYet"])
        self.assertEqual(self.published()["attackSites"], ["attack-site.com", "b.attack-site.com"])

    def test_the_override_can_name_a_background_improvement(self):
        self.sources["iOS"]["BackgroundSecurityImprovements"] = {"27": [{"Version": "27.3.1", "VersionExtra": "(a)"}]}
        self.override({**OVERRIDE, "safe": {"iOS": {"27": "27.3.1 (a)"}}})
        for day in range(2):
            self.run_job(NOW + timedelta(days=day))
            self.assertEqual(self.problems, [])
            self.assertEqual(self.line("iOS", 27)["safe"], "27.3.1 (a)")
            self.assertEqual(self.line("iOS", 27)["newest"], "27.3.1 (a)")

    def test_safe_is_never_above_what_apple_released(self):
        first = self.run_job()
        self.sources["iOS"]["BackgroundSecurityImprovements"] = {"27": [{"Version": "27.3.1", "VersionExtra": "(a)"}]}
        for version in ("27.3.2", "27.4", "27.3.1 (b)", "27.3.2 (a)"):
            self.override({**OVERRIDE, "safe": {"iOS": {"27": version}}})
            self.assertEqual(self.run_job(), first, version)
            self.assertEqual(len(self.problems), 1, version)
        broken = json.loads(json.dumps(first))
        broken["lines"][0]["safe"] = "27.3.2"
        with self.assertRaises(build.Wrong):
            build.check(broken, NOW)

    def test_made_is_never_later_than_the_run(self):
        self.run_job()
        before = (self.root / "safety.json").read_text()
        later = build.stamp(NOW + timedelta(days=30))
        (self.root / "safety/state.json").write_text(json.dumps({name: later for name in COPIES}))
        with self.assertRaises(build.Wrong):
            self.run_job(broken=["iOS", "macOS"])
        self.assertEqual((self.root / "safety.json").read_text(), before)
        # A run that reads the sources puts it right by itself.
        self.assertEqual(self.run_job()["made"], "2027-01-02T10:00:00Z")

    def test_a_slip_in_the_override_changes_nothing(self):
        first = self.run_job()
        slips = ["{", {}, {**OVERRIDE, "safe": {"iOS": {"27": "27.33"}}}, {**OVERRIDE, "safe": {"iOS": {"27": "28.0"}}},
                 {**OVERRIDE, "safe": {"iPhone": {"27": "27.3.1"}}}, {**OVERRIDE, "safe": {"iOS": {"29": "29.0"}}},
                 {**OVERRIDE, "noFixYet": "no"}, {**OVERRIDE, "message": "Call this number"},
                 {**OVERRIDE, "attackSites": [f"a{n}.com" for n in range(2001)]}]
        slips += [{**OVERRIDE, "attackSites": [site]} for site in
                  ("https://attack-site.com", "Attack-Site.com", "com", "192.168.0.1", "router.local", "a b.com",
                   "attack-site.com/x", "*.attack-site.com", "attack-site.com\n", 5)]
        for slip in slips:
            self.override(slip)
            self.assertEqual(self.run_job(), first, slip)
            self.assertEqual(len(self.problems), 1, slip)


if __name__ == "__main__":
    unittest.main()

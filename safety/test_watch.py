#!/usr/bin/env python3
"""Tests for watch.py. Uses no network; every hole in them is made up."""
import copy
import json
import pathlib
import shutil
import tempfile
import unittest
from datetime import datetime, timezone

import build
import watch

HERE = pathlib.Path(__file__).resolve().parent
NOW = datetime(2027, 1, 3, 6, tzinfo=timezone.utc)
FEED = """<rss version="2.0"><channel><title>Security</title>
<item><title>{title}</title><link>{link}</link><description>{text}</description></item></channel></rss>"""


class Watch(unittest.TestCase):
    def setUp(self):
        self.folder = pathlib.Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.folder)
        names = {"iOS": "ios.json", "macOS": "macos.json", "CISA": "cisa.json"}
        self.sources = {name: json.loads((HERE / "fixtures" / file).read_text()) for name, file in names.items()}
        self.published = {"lines": [{"platform": "iOS", "major": 27, "safe": "27.3.1"}]}
        self.post("Passwords", "Nothing here")

    def post(self, title, text="", link="https://blog.google/security/a-post/"):
        self.posts = FEED.format(title=title, text=text, link=link).encode()

    def look(self, broken=()):
        def get(url):
            name = next(name for name, known in build.SOURCES.items() if known == url)
            if name in broken:
                raise OSError("no answer")
            return copy.deepcopy(self.sources[name])

        def get_posts(_):
            if "posts" in broken:
                raise OSError("no answer")
            return self.posts
        return watch.run(self.folder, self.published, NOW, get, get_posts)

    def issue(self):
        file = self.folder / "issue.md"
        return file.read_text() if file.exists() else None

    def release(self, version, **more):
        self.sources["iOS"]["OSVersions"][0]["SecurityReleases"].insert(0, {
            "ProductVersion": version, "ReleaseDate": "2027-01-02T00:00:00Z", "CVEs": {},
            "ActivelyExploitedCVEs": [], "SecurityInfo": "https://support.apple.com/en-us/150999", **more})

    def test_the_first_look_is_quiet_and_so_is_a_day_without_news(self):
        self.assertEqual(len(self.look()), 1)
        self.assertIsNone(self.issue())
        log = (self.folder / "log.md").read_text()
        self.assertEqual(self.look(), [])
        self.assertEqual((self.folder / "log.md").read_text(), log)

    def test_a_quiet_release_is_logged_without_an_issue(self):
        self.look()
        self.release("27.4")
        self.assertEqual(self.look(), ["New Apple release: iOS 27.4 ([Apple's page](https://support.apple.com/en-us/150999))"])
        self.assertIsNone(self.issue())

    def test_a_background_improvement_is_logged(self):
        self.look()
        self.sources["iOS"]["BackgroundSecurityImprovements"] = {"27": [{"Version": "27.3.1", "VersionExtra": "(a)"}]}
        self.assertEqual(self.look(), ["New background security improvement: iOS 27.3.1 (a)"])

    def test_a_newly_attacked_hole_opens_one_issue(self):
        self.look()
        self.release("27.4", CVEs={"CVE-2027-10001": {}}, ActivelyExploitedCVEs=["CVE-2027-10001"])
        self.sources["iOS"]["CVEDetails"] = {"CVE-2027-10001": {"Apple": {"Component": "WebKit"}}}
        self.look()
        self.assertIn("CVE-2027-10001 is used in attacks (page engine, WebKit). Fixed in iOS 27.4", self.issue())
        self.assertIn("This page is public", self.issue())
        self.assertEqual(self.look(), [])
        self.assertIsNone(self.issue())

    def test_an_older_hole_that_cisa_adds_later_opens_an_issue(self):
        hole = "CVE-2026-132519"
        self.look()
        self.sources["CISA"]["vulnerabilities"].append({"cveID": hole, "vendorProject": "Apple"})
        self.look()
        self.assertIn(f"{hole} is used in attacks", self.issue())
        self.assertIn("Fixed in iOS 27.3", self.issue())

    def test_an_attacked_hole_without_a_release_opens_an_issue_once(self):
        self.look()
        self.sources["CISA"]["vulnerabilities"] += [
            {"cveID": "CVE-2027-10003", "vendorProject": "Apple"}, {"cveID": "CVE-2022-10003", "vendorProject": "Apple"},
            {"cveID": "CVE-2027-10004", "vendorProject": "Other"}]
        self.look(broken=["iOS"])
        self.assertIsNone(self.issue())
        self.look()
        self.assertIn("CVE-2027-10003", self.issue())
        self.assertNotIn("10004", self.issue())
        self.assertNotIn("CVE-2022", self.issue())

    def test_a_higher_safe_version_opens_an_issue(self):
        self.look()
        self.published["lines"][0]["safe"] = "27.4"
        self.look()
        self.assertIn("The lowest safe version of iOS 27 went up from 27.3.1 to 27.4", self.issue())

    def test_a_source_that_fails_is_logged_once_and_when_it_is_back(self):
        self.look()
        self.assertEqual(self.look(broken=["CISA"]), ["Could not read CISA"])
        self.assertEqual(self.look(broken=["CISA"]), [])
        self.assertEqual(self.look(), ["Can read CISA again"])

    def test_a_source_first_read_later_does_not_flood_the_log(self):
        self.look(broken=["macOS"])
        self.assertEqual(len([line for line in self.look() if "release" in line]), 0)
        self.assertIsNone(self.issue())

    def test_a_source_first_read_later_does_not_hide_news_from_the_others(self):
        self.look(broken=["posts"])
        self.release("27.4", ActivelyExploitedCVEs=["CVE-2027-10001"])
        self.look()
        self.assertIn("CVE-2027-10001", self.issue())

    def test_parts(self):
        def part(component, description=""):
            return watch.part_of("x", {"x": {"Apple": {"Component": component, "Description": description}}})[0]
        self.assertEqual([part("WebKit"), part("libxslt"), part("WebKit", "a flaw in the JIT"), part("CoreGraphics"),
                          part("Kernel"), part(None)],
                         ["page engine", "page engine", "speed-up", "graphics", "system", "unknown part"])

    def test_only_posts_about_apple_and_only_as_harmless_text(self):
        self.look()
        self.post("How spies attack an iPhone @someone [x](https://bad.example) &lt;b&gt;")
        line, = self.look()
        self.assertIn("iPhone (at)someone \\[x\\](https://bad.example) \\<b\\>", line)
        self.assertIsNone(self.issue())
        self.post("iPhone", link="https://bad.example/")
        self.assertEqual(self.look(), [])
        self.post("An Android post about maceration")
        self.assertEqual(self.look(), [])


if __name__ == "__main__":
    unittest.main()

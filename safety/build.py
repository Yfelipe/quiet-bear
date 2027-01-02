#!/usr/bin/env python3
"""Builds safety.json, the small file Quiet Bear reads once a day. See SAFETY_FILE.md.

    python3 safety/build.py              read the sources, write safety.json and safety/state.json
    python3 safety/build.py --dry-run    print the file instead of writing anything

Exit code 0: all is well. 2: the file was built, but a person should look.
"""
import argparse
import json
import pathlib
import re
import sys
import urllib.request
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
SOURCES = {
    "iOS": "https://sofafeed.macadmins.io/v2/ios_data_feed.json",
    "macOS": "https://sofafeed.macadmins.io/v2/macos_data_feed.json",
    "CISA": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
}
PLATFORMS = ("iOS", "macOS")
# Quiet Bear needs iOS 27 or macOS 26. Newer lines are added by themselves.
OLDEST_MAJOR = {"iOS": 27, "macOS": 26}
ALARM_AFTER = timedelta(days=3)
MAX_DOWNLOAD = 64 * 1024 * 1024
MAX_ATTACK_SITES = 2000
VERSION = re.compile(r"(\d{1,2})\.(\d{1,2})(?:\.(\d{1,2}))?(?: \(([a-z])\))?")
CVE = re.compile(r"CVE-\d{4}-\d{4,}")
HOST = re.compile(r"(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])")
PRIVATE_ENDINGS = {"local", "localhost", "internal", "lan", "home", "arpa", "test", "example", "invalid", "onion"}


class Wrong(Exception):
    """A source or the override does not look as it should."""


def parse(version):
    """'27.3.1 (a)' as (27, 3, 1, 'a'), so that versions compare in the right order."""
    match = VERSION.fullmatch(version) if isinstance(version, str) else None
    if not match:
        raise Wrong(f"not a version: {version!r}")
    major, minor, patch, letter = match.groups()
    return int(major), int(minor), int(patch or 0), letter or ""


def tidy(version):
    """Apple writes a first release as '27.0', some sources as '27'. Also '27.3.1(a)'."""
    text = re.sub(r"\s*\(([a-zA-Z])\)$", lambda m: f" ({m[1].lower()})", str(version).strip())
    return re.sub(r"^(\d+)(?= |$)", r"\1.0", text)


def stamp(moment):
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def moment(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


# Reading the sources

def read_cisa(data):
    found = {entry["cveID"] for entry in data["vulnerabilities"]}
    if len(found) < 1000 or not all(CVE.fullmatch(cve) for cve in found):
        raise Wrong("CISA's list is too short or has another shape")
    return found


def holes(value):
    """SOFA gives holes as a list of names, or as names with details."""
    return {name for name in (value or ()) if CVE.fullmatch(name)}


def read_sofa(data, platform, now):
    """{major: {"newest", "newestPosted", "releases": [(version, fixed, exploited)]}}"""
    lines = {}
    for entry in data["OSVersions"]:
        major = int(re.search(r"(\d+)$", str(entry["OSVersion"]))[1])
        if major < OLDEST_MAJOR[platform]:
            continue
        latest = entry["Latest"]
        newest = tidy(latest["ProductVersion"])
        posted = moment(latest["ReleaseDate"])
        if posted.tzinfo is None:
            posted = posted.replace(tzinfo=timezone.utc)
        if posted > now + timedelta(days=2):
            raise Wrong(f"{platform} {newest} has a date in the future")
        releases = []
        for release in entry["SecurityReleases"]:
            version = tidy(release["ProductVersion"])
            # A line can also list updates that are not for the system itself.
            if not VERSION.fullmatch(version) or parse(version)[0] != major:
                continue
            # A release above `Latest` is for some iPads only (26.7.5 was). An iPhone can't get it.
            if parse(version) > parse(newest):
                continue
            exploited = holes(release["ActivelyExploitedCVEs"])
            releases.append((version, holes(release["CVEs"]) | exploited, exploited))
        if parse(newest)[0] != major or not releases:
            raise Wrong(f"{platform} {major} has another shape")
        lines[major] = {"newest": newest, "newestPosted": posted.date().isoformat(), "releases": releases}
    if not lines:
        raise Wrong(f"no {platform} lines")
    return lines


def read_override(data):
    if set(data) - {"safe", "noFixYet", "attackSites", "why"}:
        raise Wrong("override.json has an unknown entry")
    safe = {}
    for platform, versions in data["safe"].items():
        if platform not in PLATFORMS:
            raise Wrong(f"override.json: unknown platform {platform!r}")
        for major, version in versions.items():
            if str(parse(version)[0]) != major:
                raise Wrong(f"override.json: {version} is not in the line {platform} {major}")
            safe[platform, int(major)] = version
    if not isinstance(data["noFixYet"], bool):
        raise Wrong("override.json: noFixYet must be true or false")
    sites = data["attackSites"]
    if not isinstance(sites, list) or len(sites) > MAX_ATTACK_SITES:
        raise Wrong(f"override.json: attackSites must be a list of at most {MAX_ATTACK_SITES}")
    for site in sites:
        if not isinstance(site, str) or not HOST.fullmatch(site) or site.rsplit(".", 1)[1] in PRIVATE_ENDINGS:
            raise Wrong(f"override.json: not a public site name in small letters: {site!r}")
    return {"safe": safe, "noFixYet": data["noFixYet"], "attackSites": sorted(set(sites))}


# Putting it together

def build(feeds, exploited, override, published, made):
    """The new file. A source that could not be read is None or missing. Returns (file, problems)."""
    problems = []
    before = {(line["platform"], line["major"]): line for line in (published or {}).get("lines", [])}
    lines = []
    for platform in PLATFORMS:
        feed = feeds.get(platform) or {}
        majors = set(feed) | {major for name, major in before if name == platform}
        for major in sorted(majors):
            old, new = before.get((platform, major)), feed.get(major)
            newest = new or old
            # Nothing attacked is known yet in a new line: its first release is safe.
            candidates = [(f"{major}.0", False)]
            if old:
                candidates.append((old["safe"], old["underAttack"]))
            if new:
                candidates += [(version, True) for version, fixed, marked in new["releases"]
                               if marked or fixed & (exploited or set())]
            by_hand = (override or {"safe": {}})["safe"].get((platform, major))
            if by_hand:
                # The app never goes back to a lower version, so a slip here could not be undone.
                # A letter (a background improvement) may be added: the feeds' newest never has one.
                if parse(by_hand)[:3] > parse(newest["newest"])[:3] and not (old and parse(by_hand) <= parse(old["safe"])):
                    problems.append(f"override.json asks for {platform} {by_hand}, above the newest known "
                                    f"{newest['newest']}. Left out.")
                else:
                    candidates.append((by_hand, True))
            safe, under_attack = max(candidates, key=lambda item: (parse(item[0]), item[1]))
            if parse(safe)[:3] == parse(newest["newest"])[:3]:
                newest = {**newest, "newest": max(safe, newest["newest"], key=parse)}
            elif parse(safe) > parse(newest["newest"]):
                problems.append(f"The newest {platform} {major} went down to {newest['newest']}. "
                                f"Kept the earlier one, because {safe} is already published as safe.")
                newest = old
            lines.append({"platform": platform, "major": major, "newest": newest["newest"],
                          "newestPosted": newest["newestPosted"], "safe": safe, "underAttack": under_attack})
    known = {(line["platform"], line["major"]) for line in lines}
    for platform, major in (override or {"safe": {}})["safe"]:
        if (platform, major) not in known:
            problems.append(f"override.json names {platform} {major}, which no source knows. Left out.")
    kept = override or published or {"noFixYet": False, "attackSites": []}
    return {"format": 1, "made": made, "lines": lines, "noFixYet": kept["noFixYet"],
            "attackSites": kept["attackSites"]}, problems


def check(file):
    """The last look before anything is published."""
    if not {line["platform"] for line in file["lines"]} == set(PLATFORMS):
        raise Wrong("a platform is missing")
    for line in file["lines"]:
        if not (parse(f"{line['major']}.0") <= parse(line["safe"]) <= parse(line["newest"])
                and parse(line["newest"])[0] == line["major"]):
            raise Wrong(f"versions do not fit together: {line}")
    if len(json.dumps(file)) > 200_000:
        raise Wrong("the file is too large for the app")


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "quiet-bear-safety-file"})
    with urllib.request.urlopen(request, timeout=60) as response:
        body = response.read(MAX_DOWNLOAD + 1)
    if len(body) > MAX_DOWNLOAD:
        raise Wrong("too large")
    return json.loads(body)


def run(root, now, get=download, dry_run=False):
    """Returns the problems a person should look at."""
    def load(path, default=None):
        return json.loads((root / path).read_text()) if (root / path).exists() else default

    published = load("safety.json")
    last_read = load("safety/state.json", {})
    problems, results = [], {}
    for name, url in SOURCES.items():
        try:
            data = get(url)
            results[name] = read_cisa(data) if name == "CISA" else read_sofa(data, name, now)
            last_read[name] = stamp(now)
        except Exception as error:  # any fault in a source means: keep yesterday's values
            print(f"Could not use {name}: {error!r}", file=sys.stderr)
            if name not in last_read:
                problems.append(f"{name} has never been read: {error!r}")
            elif now - moment(last_read[name]) >= ALARM_AFTER:
                problems.append(f"{name} has not been read since {last_read[name]}: {error!r}")
    try:
        override = read_override(load("safety/override.json"))
    except Exception as error:
        override = None
        problems.append(f"override.json could not be used, kept the published values: {error!r}")
    # The app stops relying on this file when `made` is over 3 days old. So `made` is the time
    # the versions were last really read, not the time the job last ran.
    times = [last_read.get(platform) for platform in PLATFORMS]
    if None in times:
        raise Wrong("the versions have never been read, so there is nothing to publish")
    file, more = build(results, results.get("CISA"), override, published, min(times))
    check(file)
    text = json.dumps(file, indent=2) + "\n"
    if dry_run:
        print(text, end="")
    else:
        (root / "safety.json").write_text(text)
        (root / "safety/state.json").write_text(json.dumps(last_read, indent=2, sort_keys=True) + "\n")
    return problems + more


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dry-run", action="store_true")
    problems = run(ROOT, datetime.now(timezone.utc), dry_run=parser.parse_args().dry_run)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    return 2 if problems else 0


if __name__ == "__main__":
    sys.exit(main())

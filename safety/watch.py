#!/usr/bin/env python3
"""Notes what is new in the public sources, as input for improving Quiet Bear. See SAFETY_FILE.md.

    python3 safety/watch.py FOLDER       FOLDER holds log.md and seen.json, from the branch `watch`

Writes FOLDER/issue.md when a person should check the browser against something new.
Reads public sources only. Nothing comes from anyone's phone.
"""
import json
import pathlib
import re
import sys
from datetime import datetime, timezone

import build

# Posts are only listed in the log. They never open an issue or change a safe version.
# The last value: also look in the full text, for a source whose titles seldom name a device.
BLOGS = {
    "Google's security blog": ("https://blog.google/security/rss/", "blog.google", False),
    "The Citizen Lab": ("https://citizenlab.ca/feed/", "citizenlab.ca", True),
}
FULL_TEXT = "{http://purl.org/rss/1.0/modules/content/}encoded"
APPLE_WORDS = re.compile(r"\b(iphones?|ipados|ios|macos|macs?|safari|webkit|apple)\b", re.I)
PARTS = (  # the first that fits wins; anything else is "system"
    ("speed-up", re.compile(r"javascriptcore|\bjit\b", re.I)),
    ("page engine", re.compile(r"webkit|webcore|webrtc|webgpu|angle|libxslt|libxml2|safari", re.I)),
    ("graphics", re.compile(r"graphics|imageio|gpu|framebuffer|iosurface|metal|fontparser|coretext|jpeg|scenekit|model i/o", re.I)),
)
QUESTIONS = """\
Questions to answer:

1. Does each level (Sandbox, Hardened, Trusted) already stop it?
2. Does `safety/override.json` or the version built into the app need raising?
3. Is there a new idea for the browser in it?

This page is public. Please keep the answers in the project, not here."""


def plain(text, limit=160):
    """Words from outside, made harmless for a public Markdown page."""
    text = " ".join(str(text).split())[:limit]
    return re.sub(r"([\\`*_{}\[\]<>#|!~])", r"\\\1", text).replace("@", "(at)")


def link(url, host):
    return url if re.fullmatch(rf"https://{re.escape(host)}/[\w./?=&%-]*", str(url)) else None


def part_of(cve, details):
    """('page engine', 'WebKit'), or 'unknown part' when the source does not say."""
    apple = (details.get(cve) or {}).get("Apple") or {}
    component = apple.get("Component")
    if not component:
        return "unknown part", None
    # WebKit's speed-up is only named in the description.
    for part, pattern in PARTS:
        if pattern.search(component) or part == "speed-up" and pattern.search(str(apple.get("Description"))):
            return part, component
    return "system", component


def with_link(text, url):
    return f"{text} ([Apple's page]({url}))" if url else text


def look_at_sofa(data, platform, exploited):
    """{key: sentence} for everything in the feed worth noting, and the attacked holes apart."""
    notes, attacked = {}, {}
    details = data.get("CVEDetails") or {}
    for entry in data["OSVersions"]:
        major = int(re.search(r"(\d+)$", str(entry["OSVersion"]))[1])
        if major < build.OLDEST_MAJOR[platform]:
            continue
        for release in entry["SecurityReleases"]:
            version = build.tidy(release["ProductVersion"])
            if not build.VERSION.fullmatch(version):
                continue
            page = link(release.get("SecurityInfo"), "support.apple.com")
            notes[f"{platform} {version}"] = with_link(f"New Apple release: {platform} {version}", page)
            marked = build.holes(release["ActivelyExploitedCVEs"])
            for cve in sorted(marked | build.holes(release["CVEs"]) & exploited):
                part, component = part_of(cve, details)
                where = f"{part}, {plain(component, 60)}" if component else part
                attacked[cve] = with_link(f"{cve} is used in attacks ({where}). Fixed in {platform} {version}", page)
        for improvement in (data.get("BackgroundSecurityImprovements") or {}).get(str(major), ()):
            version = build.tidy(f"{improvement['Version']} {improvement['VersionExtra']}")
            if build.VERSION.fullmatch(version):
                page = link(improvement.get("SecurityInfo"), "support.apple.com")
                notes[f"{platform} {version}"] = with_link(
                    f"New background security improvement: {platform} {version}", page)
    return notes, attacked


def unfixed(data, now):
    """Recent Apple holes on CISA's list. Used for those that no Apple release mentions yet."""
    return {entry["cveID"]: f"{entry['cveID']} is used in attacks on Apple devices, says CISA. "
                            "No Apple release in our sources names it, so it may have no fix yet"
            for entry in data["vulnerabilities"]
            if entry.get("vendorProject") == "Apple" and int(entry["cveID"][4:8]) >= now.year - 1}


def look_at_posts(body, name):
    """{link: title} of posts that are about Apple's devices."""
    _, host, full_text = BLOGS[name]
    posts = {}
    for item in build.feed_items(body):
        title, url = item.findtext("title") or "", link((item.findtext("link") or "").strip(), host)
        text = [title, item.findtext("description") or "", (item.findtext(FULL_TEXT) or "") if full_text else ""]
        # Without the page's own code, so that an address or a picture's name doesn't count.
        if url and APPLE_WORDS.search(re.sub(r"<[^>]*>", " ", " ".join(text))):
            posts[url] = f"New post from {name}: [{plain(title)}]({url})"
    return posts


def run(folder, published, now, get=build.download, get_feed=build.fetch):
    """Updates log.md and seen.json, writes issue.md if needed. Returns the new log lines."""
    folder.mkdir(parents=True, exist_ok=True)
    seen_file, log_file, issue_file = folder / "seen.json", folder / "log.md", folder / "issue.md"
    first = not seen_file.exists()
    seen = {"notes": [], "attacked": [], "safe": {}, "down": [], "read": []} if first \
        else json.loads(seen_file.read_text())
    issue_file.unlink(missing_ok=True)
    notes, attacked, down, ok = {}, {}, [], []
    # What a source says the first time it is read is where we start, not news.
    known = set(seen["read"])
    started = {"notes": set(), "attacked": set()}

    def source(name, work):
        try:
            result = work()
            ok.append(name)
            return result
        except Exception as error:  # a source that fails must not stop the others
            print(f"Could not use {name}: {error!r}", file=sys.stderr)
            down.append(name)

    def sofa(platform):
        data = get(build.SOURCES[platform])
        build.read_sofa(data, platform, now)
        return look_at_sofa(data, platform, exploited)

    def cisa():
        data = get(build.SOURCES["CISA"])
        return build.read_cisa(data), unfixed(data, now)

    exploited, waiting = source("CISA", cisa) or (set(), {})
    by_name = {name: source(name, lambda name=name: sofa(name)) for name in build.PLATFORMS}
    for name, result in by_name.items():
        if result:
            notes.update(result[0])
            for cve, sentence in result[1].items():
                attacked.setdefault(cve, sentence)
            if name not in known:
                started["notes"] |= set(result[0])
                started["attacked"] |= set(result[1])
    # Only when both feeds were read can we say that no release names a hole.
    if all(by_name.values()):
        for cve, sentence in waiting.items():
            attacked.setdefault(cve, sentence)
        if "CISA" not in known:
            started["attacked"] |= set(waiting)
    # Apple's own feed, for what SOFA does not have yet.
    early = {}
    for platform, version, _, url in source(
            build.APPLE, lambda: build.read_apple(get_feed(build.APPLE_FEED), now)) or ():
        key, page = f"{platform} {version}", link(url, "developer.apple.com")
        if key not in notes:
            early[key] = with_link(f"New Apple release: {key}", page) + \
                ". SOFA does not list it yet, so whether it fixes an attacked hole is not known here"
    notes.update(early)
    if build.APPLE not in known:
        started["notes"] |= set(early)
    for name, (url, _, _) in BLOGS.items():
        posts = source(name, lambda name=name, url=url: look_at_posts(get_feed(url), name)) or {}
        notes.update(posts)
        if name not in known:
            started["notes"] |= set(posts)

    lines, urgent = [], []
    new = [name for name in ok if name not in known]
    if new:
        lines.append(f"Started watching {', '.join(new)}. Everything already known there is left out")
    lines += [notes[key] for key in notes if key not in seen["notes"] and key not in started["notes"]]
    urgent += [attacked[key] for key in attacked if key not in seen["attacked"] and key not in started["attacked"]]
    lines += urgent
    for line in published["lines"]:
        name = f"{line['platform']} {line['major']}"
        before = seen["safe"].get(name)
        if before and build.parse(line["safe"]) > build.parse(before):
            urgent.append(f"The lowest safe version of {name} went up from {before} to {line['safe']}")
            lines.append(urgent[-1])
        seen["safe"][name] = line["safe"]
    lines += [f"Could not read {name}" for name in down if name not in seen["down"]]
    lines += [f"Can read {name} again" for name in seen["down"] if name in ok]

    seen["notes"] = sorted(set(seen["notes"]) | set(notes))
    seen["attacked"] = sorted(set(seen["attacked"]) | set(attacked))
    seen["read"] = sorted(set(seen["read"]) | set(ok))
    seen["down"] = sorted(down)
    seen_file.write_text(json.dumps(seen, indent=1) + "\n")
    if lines:
        text = log_file.read_text() if log_file.exists() else \
            "# What is new\n\nWritten by the daily job from public sources. See `SAFETY_FILE.md` on `main`.\n"
        log_file.write_text(f"{text}\n## {now:%Y-%m-%d}\n\n" + "".join(f"- {line}.\n" for line in lines))
    if urgent:
        issue_file.write_text("The daily job found this in public sources:\n\n"
                              + "".join(f"- {line}.\n" for line in urgent) + f"\n{QUESTIONS}\n")
    return lines


if __name__ == "__main__":
    for line in run(pathlib.Path(sys.argv[1]), json.loads((build.ROOT / "safety.json").read_text()),
                    datetime.now(timezone.utc)):
        print(line)

# The safety file

`safety.json` tells the Quiet Bear app which iOS and macOS versions are safe to browse with. It is served at
<https://yfelipe.github.io/quiet-bear/safety.json>, and the app reads it about once a day. It holds only public facts.
The app sends nothing here.

## What is in it

| Entry | Meaning |
| --- | --- |
| `made` | When the versions were last really read from the sources, never later than the run itself. If this is more than 3 days ago, the file is stale. |
| `lines` | One entry per platform and major version, from iOS 27 and macOS 26 up. New majors are added automatically. |
| `newest`, `newestPosted` | The newest version Apple offers in that line, and its date. |
| `safe` | The lowest version of that line without a hole known to be used in attacks. It never goes down. |
| `underAttack` | True when `safe` comes from a hole known to be used in attacks. |
| `noFixYet` | True while there are attacks that Apple has not fixed. Set by hand. |
| `attackSites` | Sites known to be used in attacks. Set by hand, at most 2,000. |

Versions can carry a letter, such as `27.3.1 (a)`.

## Where it comes from

The job in `.github/workflows/safety.yml` runs every day at 05:17 UTC. `safety/build.py` reads:

- [SOFA](https://sofa.macadmins.io) for Apple's releases and the holes they fix,
- [CISA's list](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) of holes used in attacks,
- [Apple's release feed](https://developer.apple.com/news/releases/), as a second check, so that a new version is not
  missed when SOFA is late. It can raise `newest`, but not `safe`, because it does not say what was fixed. It does not
  list updates for older Macs,
- `safety/override.json`, written by hand.

If a source can't be read, its values from the day before stay. `safety/state.json` remembers when each was last read.

## Changing it by hand

Edit `safety/override.json` on `main`. The job then runs by itself within a few minutes.

- `safe`: a version per platform and major, such as `"iOS": { "27": "27.3.1" }`. The higher of this and the job's own
  answer wins. **Raising it can't be undone**, because the app also never goes back. A version that Apple has
  not released is refused, also one with a letter that no source lists.
- `noFixYet`: `true` or `false`.
- `attackSites`: site names in small letters, without `https://`, such as `"attack-site.com"`.
- `why`: a note for people. It is not published in the file. This repository is public, so the note is too.

Apple's background security improvements (the versions with a letter) are not picked up by the job. If one matters, put
it in `safe` by hand.

If the edit has a mistake, the published values stay and the job fails, so GitHub mails the owner.

## Watching for news

After the file, `safety/watch.py` compares the public sources with the day before and writes what is new to
[`watch/log.md`](https://github.com/Yfelipe/quiet-bear/blob/watch/watch/log.md) on the branch `watch`, which is not part
of the published page: new Apple releases and background security improvements, holes newly known to be used in attacks,
a `safe` version that went up, sources that fail, and posts that mention Apple's
devices on Google's security blog and from The Citizen Lab. Posts are only listed, as titles and links.

For a newly attacked hole, or a `safe` version that went up, it also opens an issue, "Check Quiet Bear against this".
**The log and the issues are public.** Don't answer there what Quiet Bear does or doesn't stop. iVerify's blog is left
out, because it has no feed.

## If the job stops

The job fails, and GitHub mails the owner, when a source has not been read for 3 days or `override.json` has a mistake.
If nobody acts, `made` stops moving. Once it is over 3 days old the app should stop using the file, rely on Apple's own
version list instead, and be stricter: any iPhone below Apple's newest version then counts as at risk.

To run it again: Actions, "Safety file", "Run workflow". To try it on your own computer without changing anything:

```
python3 safety/test_build.py
python3 safety/test_watch.py
python3 safety/build.py --dry-run
```

#!/usr/bin/env python3
"""
Builds SIMGUARD's scam website list for the app to download.

Takes a public, curated list of phishing sites, removes every real, popular site from it,
and writes a small signed index plus a compact base file. The app checks links against it
on the phone; no link ever leaves the phone.

  build_scam_sites.py build   --out DIR [--key PEM] [--cache DIR] [--offline]
  build_scam_sites.py lookup  --out DIR host...        (what would the app say?)

Files written to DIR:
  index.json       small, signed, fetched often: version, base file name and hash, and the
                   sites added to / removed from the base since it was built
  index.json.sig   ECDSA P-256 / SHA-256 signature of index.json (base64 DER)
  base-N.bin       sorted 6-byte fingerprints of every listed site; rebuilt rarely
  allow.txt        sites that must never be listed (one per line) - edit by hand
  extra.txt        sites to list that the sources do not have - edit by hand

Sources and licences: PhishDestroy "destroylist" (MIT). Cleaning uses the Majestic Million
(CC BY 3.0), the Chrome UX Report top sites (CC BY 4.0) and the Public Suffix List (MPL 2.0);
none of them is redistributed.
Standard library only; signing uses the openssl command.
"""
import argparse, csv, datetime, hashlib, http.client, io, json, os, re, subprocess, sys, time
import urllib.error, urllib.request

SOURCES = {
    "live": "https://raw.githubusercontent.com/phishdestroy/destroylist/main/dns/active_domains.txt",
    "hot": "https://raw.githubusercontent.com/phishdestroy/destroylist/dist/hotlist.json",
}
MAJESTIC = "https://downloads.majestic.com/majestic_million.csv"
CRUX = "https://raw.githubusercontent.com/zakird/crux-top-lists/main/data/global/current.csv.gz"
PSL = "https://publicsuffix.org/list/public_suffix_list.dat"

SCHEMA = 1
FP_BYTES = 6
MIN_SITES, MAX_SITES = 20_000, 600_000      # outside this the sources are broken: publish nothing
MAX_SHRINK = 0.5                             # the list may not lose half its sites in one run
REBUILD_AFTER_CHANGES = 4_000
REBUILD_AFTER_DAYS = 21
RETRY_WAITS = (5, 20, 45)                    # a source that is busy gets three more tries
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def fetch(url, cache, name, offline):
    path = os.path.join(cache, name) if cache else None
    if offline:
        return open(path, "rb").read()
    req = urllib.request.Request(url, headers={"User-Agent": "scam-site-list-builder"})
    data = None
    for wait in RETRY_WAITS + (None,):
        try:
            data = urllib.request.urlopen(req, timeout=120).read()
            break
        except urllib.error.HTTPError as e:
            # A missing or forbidden file will not fix itself; a busy server will.
            if wait is None or not (e.code in (408, 425, 429) or e.code >= 500):
                raise
            why = "HTTP %d" % e.code
        except (OSError, http.client.HTTPException) as e:   # no connection, timeout, download cut short
            if wait is None:
                raise
            why = type(e).__name__
        print("%s: %s, trying again in %ds" % (name, why, wait), file=sys.stderr)
        time.sleep(wait)
    if path:
        os.makedirs(cache, exist_ok=True)
        open(path, "wb").write(data)
    return data


def norm(raw):
    h = raw.strip().lower().rstrip(".")
    h = re.sub(r"^[a-z]+://", "", h).split("/")[0].split("?")[0].split("#")[0].split("@")[-1].split(":")[0]
    if h.startswith("www."):
        h = h[4:]
    try:
        h = h.encode("idna").decode("ascii") if any(ord(c) > 127 for c in h) else h
    except UnicodeError:
        return None
    return h if HOST_RE.match(h) else None


class Suffixes:
    """Public Suffix List, private section included, so evil.pages.dev counts as its own site."""

    def __init__(self, text):
        self.rules, self.wild, self.exc = set(), set(), set()
        for line in text.splitlines():
            line = line.split("//")[0].strip().lower()
            if not line:
                continue
            try:
                line = ".".join(p if p in ("*",) or p.startswith("!") else p.encode("idna").decode() for p in line.split("."))
            except UnicodeError:
                continue
            if line.startswith("!"):
                self.exc.add(line[1:])
            elif line.startswith("*."):
                self.wild.add(line[2:])
            else:
                self.rules.add(line)

    def suffix_len(self, labels):
        best = 1
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            n = len(labels) - i
            if cand in self.exc:
                return n - 1
            if cand in self.rules:
                best = max(best, n)
            if i + 1 < len(labels) and ".".join(labels[i + 1:]) in self.wild:
                best = max(best, n)
        return best

    def site(self, host):
        """The registrable name, or None when the host is itself a public suffix (pages.dev, co.uk)."""
        labels = host.split(".")
        n = self.suffix_len(labels)
        return None if len(labels) <= n else ".".join(labels[-(n + 1):])


def fp(host):
    return hashlib.sha256(host.encode("ascii")).digest()[:FP_BYTES]


def read_lines(path):
    if not os.path.exists(path):
        return set()
    return {h for l in open(path, encoding="utf-8") for h in [norm(l.split("#")[0])] if h}


def collect(cache, offline, top_n):
    live = fetch(SOURCES["live"], cache, "live.txt", offline).decode("utf-8", "replace")
    hot = json.loads(fetch(SOURCES["hot"], cache, "hot.json", offline))
    raw = {h for l in live.splitlines() for h in [norm(l)] if h}
    fresh = {h for x in hot.get("primary", {}).get("added", []) for h in [norm(str(x))] if h}
    gone = {h for x in hot.get("primary", {}).get("removed", []) for h in [norm(str(x))] if h}
    psl = Suffixes(fetch(PSL, cache, "psl.dat", offline).decode("utf-8"))
    top = set()
    for i, row in enumerate(csv.reader(io.StringIO(fetch(MAJESTIC, cache, "majestic.csv", offline).decode("utf-8", "replace")))):
        if i == 0:
            continue
        if i > top_n:
            break
        h = norm(row[2])
        if h:
            top.add(h)
    # Sites that real Chrome users visit, from the Chrome UX Report.
    import gzip
    seen = 0
    for i, row in enumerate(csv.reader(io.StringIO(gzip.decompress(fetch(CRUX, cache, "crux.csv.gz", offline)).decode("utf-8", "replace")))):
        h = norm(row[0]) if i else None
        if h:
            seen += 1
            top.add(h)
            site = psl.site(h)
            if site:
                top.add(site)
    if seen < 500_000:
        sys.exit("visited-site list looks broken: publishing nothing")
    if len(top) < top_n * 0.9:
        sys.exit("popular-site list looks broken: publishing nothing")
    return (raw | fresh) - gone, psl, top


def clean(hosts, psl, top, allow):
    kept, dropped = set(), {"suffix": 0, "popular": 0, "allowed": 0}
    for h in hosts:
        site = psl.site(h)
        if site is None:
            dropped["suffix"] += 1          # a whole hosting platform or country ending
        elif site in top or h in top:
            dropped["popular"] += 1         # a real, well-known site (or a page on one)
        elif h in allow or site in allow:
            dropped["allowed"] += 1
        else:
            kept.add(h)
    return kept, dropped


def sign(path, key):
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, path], check=True, capture_output=True).stdout
    import base64
    open(path + ".sig", "w").write(base64.b64encode(sig).decode() + "\n")


def load_index(out):
    p = os.path.join(out, "index.json")
    return json.load(open(p)) if os.path.exists(p) else None


def read_base(out, index):
    if not index:
        return None
    p = os.path.join(out, index["base"]["file"])
    if not os.path.exists(p):
        return None
    b = open(p, "rb").read()
    if hashlib.sha256(b).hexdigest() != index["base"]["sha256"]:
        return None
    return {b[i:i + FP_BYTES] for i in range(0, len(b), FP_BYTES)}


def build(a):
    os.makedirs(a.out, exist_ok=True)
    hosts, psl, top = collect(a.cache, a.offline, a.top)
    allow = read_lines(os.path.join(a.out, "allow.txt"))
    extra = read_lines(os.path.join(a.out, "extra.txt"))
    kept, dropped = clean(hosts | extra, psl, top, allow)
    print(f"sources {len(hosts)} | kept {len(kept)} | dropped {dropped}")
    if not MIN_SITES <= len(kept) <= MAX_SITES:
        sys.exit(f"{len(kept)} sites is outside {MIN_SITES}..{MAX_SITES}: publishing nothing")
    old = load_index(a.out)
    if old and len(kept) < old["count"] * MAX_SHRINK:
        sys.exit(f"list shrank from {old['count']} to {len(kept)}: publishing nothing")

    now = datetime.datetime.now(datetime.timezone.utc)
    want = {fp(h) for h in kept}
    base = read_base(a.out, old)
    age = (now - datetime.datetime.fromisoformat(old["base"]["built"])).days if old and base is not None else 10 ** 6
    if base is None or len(want ^ base) > REBUILD_AFTER_CHANGES or age >= REBUILD_AFTER_DAYS:
        number = (old["base"]["number"] + 1) if old else 1
        name = f"base-{number}.bin"
        blob = b"".join(sorted(want))
        open(os.path.join(a.out, name), "wb").write(blob)
        base, base_info = want, {"file": name, "number": number, "sha256": hashlib.sha256(blob).hexdigest(),
                                 "count": len(want), "built": now.isoformat(timespec="seconds")}
        for f in os.listdir(a.out):
            if re.fullmatch(r"base-\d+\.bin", f) and f != name and (not old or f != old["base"]["file"]):
                os.remove(os.path.join(a.out, f))   # keep the previous base one more round for phones mid-download
    else:
        base_info = old["base"]
    add = sorted(x.hex() for x in want - base)
    remove = sorted(x.hex() for x in base - want)
    if old and old["base"] == base_info and old["add"] == add and old["remove"] == remove:
        print("no change")
        return
    index = {"schema": SCHEMA, "version": (old["version"] + 1) if old else 1,
             "generated": now.isoformat(timespec="seconds"), "count": len(want),
             "base": base_info, "add": add, "remove": remove}
    path = os.path.join(a.out, "index.json")
    open(path, "w").write(json.dumps(index, separators=(",", ":")) + "\n")
    if a.key:
        sign(path, a.key)
    print(f"published v{index['version']}: {len(want)} sites, base {base_info['file']} ({base_info['count']}), +{len(add)} -{len(remove)}, index {os.path.getsize(path)} bytes")
    if a.dump:
        open(a.dump, "w").write("\n".join(sorted(kept)) + "\n")


def lookup(a):
    index = load_index(a.out)
    base = read_base(a.out, index) or set()
    add = {bytes.fromhex(x) for x in index["add"]}
    remove = {bytes.fromhex(x) for x in index["remove"]}
    for raw in a.hosts:
        h = norm(raw)
        parts = h.split(".") if h else []
        hit = any((f in base or f in add) and f not in remove
                  for i in range(len(parts) - 1) for f in [fp(".".join(parts[i:]))])
        print(("LISTED  " if hit else "not listed  ") + raw)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    s = p.add_subparsers(dest="cmd", required=True)
    b = s.add_parser("build"); b.add_argument("--out", required=True); b.add_argument("--key"); b.add_argument("--cache")
    b.add_argument("--offline", action="store_true"); b.add_argument("--top", type=int, default=1_000_000); b.add_argument("--dump")
    b.set_defaults(fn=build)
    l = s.add_parser("lookup"); l.add_argument("--out", required=True); l.add_argument("hosts", nargs="+"); l.set_defaults(fn=lookup)
    a = p.parse_args(); a.fn(a)

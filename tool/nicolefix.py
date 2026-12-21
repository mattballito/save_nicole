#!/usr/bin/env python3
"""nicolefix - repair the "Monty not fully interrogated" outcome in a GTA VI story save
(LARP / VODKA save containers), so The Cartel Heist gets its full vault timer.

It never modifies an existing save. It reads one slot and writes a patched copy
into a new, empty slot.

    nicolefix.py keys import path/to/gta6_save_tool.py
    nicolefix.py list
    nicolefix.py fix --from SARC0002
"""
import argparse, ast, glob, json, os, re, shutil, struct, subprocess, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import savelib as sl

HEIST_BLOCK = 0xE9BCF3C7        # ScriptHeist
FLOW_BLOCK = 0xD9851844         # story flow
UNLOCK_LIST = b'"$0x13d56f77":['
CARTEL_HEIST = "0xcab3254f"
# The three unlocks the game adds when The Missing Link ends with "Fully Interrogated".
MONTY_UNLOCKS = ("0xf452267f", "0xd27a069b", "0xfa0ce8b8")
NODE_MISSING_LINK = 0x685239C0
GAME_PROCESSES = ("vodka.exe", "americaslauncher.exe")
MANUAL_SLOTS = ["SARC%04d" % i for i in range(15)]


def die(msg):
    sys.exit("error: " + msg)


# ---------------------------------------------------------------- keys
def cmd_keys_import(a):
    """Read the four constants out of alfizari's gta6_save_tool.py without running it."""
    want = {"SAVE_KEY": "key", "INITIAL_COUNTER": "counter", "INNER_STATE": "inner", "OUTER_STATE": "outer"}
    got = {}
    for node in ast.walk(ast.parse(open(a.source, encoding="utf-8").read())):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        name = getattr(node.targets[0], "id", None)
        if name not in want:
            continue
        v = node.value
        if isinstance(v, ast.Call) and getattr(v.func, "attr", "") == "fromhex":
            got[want[name]] = ast.literal_eval(v.args[0])
        else:
            got[want[name]] = list(ast.literal_eval(v))
    if set(got) != set(want.values()):
        die("could not find all of %s in %s" % (", ".join(want), a.source))
    if len(got["key"]) != 64 or len(got["counter"]) != 32 or len(got["inner"]) != 8 or len(got["outer"]) != 8:
        die("constants have unexpected sizes")
    dst = os.environ.get("GTA6_KEYS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.json")
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(got, f)
    print("wrote %s (keep this file private; do not commit it)" % dst)


# ---------------------------------------------------------------- locating saves
def find_profile(arg):
    """Return the folder that directly contains the SARCxxxx~hash slot folders."""
    if arg:
        roots = [arg]
    else:
        roots = []
        if os.environ.get("LOCALAPPDATA"):
            roots.append(os.path.join(os.environ["LOCALAPPDATA"], "larp", "data"))
        roots += glob.glob("/mnt/c/Users/*/AppData/Local/larp/data")
    hits = set()
    for r in roots:
        for pat in ("", "*", "*/*", "*/*/*", "*/*/*/*"):
            for p in glob.glob(os.path.join(r, pat, "SARC[0-9][0-9][0-9][0-9]~*")):
                hits.add(os.path.dirname(os.path.abspath(p)))
    if not hits:
        die("no LARP story saves found%s; pass --saves <folder>" % (" under " + arg if arg else ""))
    if len(hits) > 1:
        die("several save profiles found, pick one with --saves:\n  " + "\n  ".join(sorted(hits)))
    return hits.pop()


def slots(profile):
    """{slot name: path of file '0' in its newest version folder}"""
    out = {}
    for d in sorted(glob.glob(os.path.join(profile, "SARC[0-9][0-9][0-9][0-9]~*"))):
        name = os.path.basename(d).split("~")[0]
        vs = [(int(m.group(1)), p) for p in glob.glob(os.path.join(d, "v*"))
              for m in [re.fullmatch(r"v(\d+)", os.path.basename(p))] if m]
        if vs and os.path.isfile(os.path.join(max(vs)[1], "0")):
            out[name] = os.path.join(max(vs)[1], "0")
    return out


def game_running():
    for exe in ("tasklist", "tasklist.exe"):
        try:
            txt = subprocess.run([exe], capture_output=True, text=True, timeout=20).stdout.lower()
        except (OSError, subprocess.SubprocessError):
            continue
        return [p for p in GAME_PROCESSES if p in txt]
    return None  # could not check (not Windows / WSL)


# ---------------------------------------------------------------- save inspection
def block(jsav, h):
    for _, hh, off, size in sl.jsav_blocks(jsav):
        if hh == h:
            return jsav[off:off + size]
    return None


def unlock_list_span(blk):
    """(start, end) of the text between [ and ] of the heist unlock list."""
    i = blk.find(UNLOCK_LIST)
    if i < 0 or blk.find(UNLOCK_LIST, i + 1) >= 0:
        return None
    start = i + len(UNLOCK_LIST)
    end = blk.find(b"]", start)   # entries contain no ']' (flat objects of hash strings)
    return (start, end) if end > 0 else None


def inspect(jsav):
    info = dict(heist_block=False, have=[], missing=list(MONTY_UNLOCKS),
                missing_link_active=False, heist_active=False)
    blk = block(jsav, HEIST_BLOCK)
    span = unlock_list_span(blk) if blk else None
    if span:
        info["heist_block"] = True
        pairs = re.findall(rb'\{"\$0x6af8802a":\{"\$data":"(0x[0-9a-f]{8})"\},"\$0x7f8ac802":\{"\$data":"(0x[0-9a-f]{8})"\}\}',
                           blk[span[0]:span[1]])
        mine = {u.decode() for h, u in pairs if h.decode() == CARTEL_HEIST}
        info["have"] = [u for u in MONTY_UNLOCKS if u in mine]
        info["missing"] = [u for u in MONTY_UNLOCKS if u not in mine]
        m = re.search(rb'"\$0xa68c48d1":\[(.*?)\]', blk[span[1]:], re.S)   # heists currently in preparation
        info["heist_active"] = bool(m) and CARTEL_HEIST.encode() in m.group(1)
    fb = block(jsav, FLOW_BLOCK)
    # Mission nodes sit in the flow block's active list only while the mission is available/in progress.
    m = re.search(rb'"\$0xaabfe8db":\[(.*?)\]', fb or b"", re.S)
    if m:
        active = {int(x) & 0xFFFFFFFF for x in re.findall(rb'"\$0xe30a73b2":(-?\d+)', m.group(1))}
        info["missing_link_active"] = NODE_MISSING_LINK in active
    return info


def status(info):
    if not info["heist_block"]:
        return "no heist data"
    if not info["missing"]:
        return "Monty fully interrogated - nothing to fix"
    if not info["heist_active"]:
        return "Cartel Heist not in preparation (not reached yet, or already done)"
    if info["missing_link_active"]:
        return "The Missing Link still to play - just fully interrogate Monty"
    return "FIXABLE: %d of 3 full-interrogation unlocks missing" % len(info["missing"])


def patch(jsav, missing):
    blk = block(jsav, HEIST_BLOCK)
    s, e = unlock_list_span(blk)
    add = b",".join(b'{"$0x6af8802a":{"$data":"%s"},"$0x7f8ac802":{"$data":"%s"}}' % (CARTEL_HEIST.encode(), u.encode())
                    for u in missing)
    if blk[s:e].strip():
        add = b"," + add
    return sl.jsav_replace_block(jsav, HEIST_BLOCK, blk[:e] + add + blk[e:])


# ---------------------------------------------------------------- commands
def cmd_list(a):
    profile = find_profile(a.saves)
    print(profile)
    for name, path in slots(profile).items():
        raw = open(path, "rb").read()
        try:
            jsav, _ = sl.decode(raw)
        except ValueError as ex:
            print("  %-9s unreadable (%s)" % (name, ex)); continue
        h = sl.parse_header(raw)
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(h["timestamp"]))
        print("  %-9s %s  %-34s %s" % (name, when, h["title"][:34], status(inspect(jsav))))


def cmd_fix(a):
    profile = find_profile(a.saves)
    have = slots(profile)
    if a.source not in have:
        die("slot %s not found; available: %s" % (a.source, ", ".join(have) or "none"))
    target = a.to or next((s for s in MANUAL_SLOTS if not glob.glob(os.path.join(profile, s + "~*"))), None)
    if not target:
        die("no empty manual slot left; delete a save in game first, or pass --to")
    if not re.fullmatch(r"SARC\d{4}", target):
        die("--to must look like SARC0007")
    dest = os.path.join(profile, sl.slot_folder(target))
    if glob.glob(os.path.join(profile, target + "~*")):
        die("slot %s already exists; this tool never overwrites a save" % target)

    raw = open(have[a.source], "rb").read()
    jsav, _ = sl.decode(raw)                    # raises unless every checksum passes
    hdr, info = sl.parse_header(raw), inspect(jsav)
    print("source: %s  \"%s\"  -> %s" % (a.source, hdr["title"], status(info)))
    if not info["heist_block"]:
        die("this save has no heist unlock list")
    if not info["missing"]:
        print("nothing to do."); return
    if not a.force:
        if not info["heist_active"]:
            die("the Cartel Heist is not in preparation in this save (not reached yet, or already finished); "
                "patching would change nothing useful (--force to do it anyway)")
        if info["missing_link_active"]:
            die("The Missing Link has not been played yet in this save. Play it and fully interrogate Monty "
                "instead (--force to patch anyway)")

    new_jsav = patch(jsav, info["missing"])
    title = a.title or (hdr["title"] + " (Monty fix)")
    f0 = sl.encode(new_jsav, raw, slot=target, title=title, timestamp=int(time.time()))

    # Verify the result exactly as a reader would, and that only the one block changed.
    back, _ = sl.decode(f0)
    assert back == new_jsav and not inspect(back)["missing"]
    old = {h: jsav[o:o + n] for _, h, o, n in sl.jsav_blocks(jsav)}
    new = {h: back[o:o + n] for _, h, o, n in sl.jsav_blocks(back)}
    assert list(old) == list(new) and [h for h in old if old[h] != new[h]] == [HEIST_BLOCK]

    print("patch:  +%d unlock(s) %s in ScriptHeist; all other %d blocks unchanged"
          % (len(info["missing"]), " ".join(info["missing"]), len(old) - 1))
    if a.dry_run:
        print("dry run: would write %s" % dest); return
    running = game_running()
    if running and not a.force:
        die("close the game and launcher first (%s is running)" % ", ".join(running))
    if running is None:
        print("note:   could not check for a running game - make sure it is closed")
    tmp = dest + ".tmp"
    os.makedirs(os.path.join(tmp, "v1"))
    for name, data in (("0", f0), ("1", sl.sidecar(f0)), ("manifest", sl.manifest(target)), ("blobs", struct.pack("<I", 2))):
        with open(os.path.join(tmp, "v1", name), "wb") as f:
            f.write(data)
    os.rename(tmp, dest)
    print("wrote:  %s\nLoad \"%s\" in game. To undo, delete that folder (game closed)." % (dest, title))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    k = sub.add_parser("keys", help="set up key material").add_subparsers(dest="kcmd", required=True)
    ki = k.add_parser("import", help="read the constants from a local copy of alfizari's gta6_save_tool.py")
    ki.add_argument("source"); ki.set_defaults(fn=cmd_keys_import)
    ls = sub.add_parser("list", help="show every story save and whether it needs the fix")
    ls.add_argument("--saves", help="LARP saves folder (auto-detected if omitted)"); ls.set_defaults(fn=cmd_list)
    fx = sub.add_parser("fix", help="write a patched copy of a save into an empty slot")
    fx.add_argument("--saves", help="LARP saves folder (auto-detected if omitted)")
    fx.add_argument("--from", dest="source", required=True, metavar="SLOT", help="slot to copy, e.g. SARC0002")
    fx.add_argument("--to", metavar="SLOT", help="empty slot to create (default: first free of SARC0000-0014)")
    fx.add_argument("--title", help="save title shown in game")
    fx.add_argument("--dry-run", action="store_true", help="do everything except write")
    fx.add_argument("--force", action="store_true", help="skip the story-state and running-game safety checks")
    fx.set_defaults(fn=cmd_fix)
    a = p.parse_args()
    a.fn(a)


if __name__ == "__main__":
    main()

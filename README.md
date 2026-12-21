# nicolefix

Fixes the "dropped Monty too early" outcome in a GTA VI story save on PC
(LARP / VODKA save containers, Xbox Series build 1.0.2.1).

If The Missing Link ends before the "Fully Interrogated" notification, The
Cartel Heist gets a shorter vault timer and a perfect heist is out of reach.
The game offers no way to replay the mission. This tool writes a copy of your
save, into an empty slot, that records the full interrogation.

## What it changes

The outcome is stored in the `ScriptHeist` save block (`0xe9bcf3c7`) as a list
of `{HeistId, UnlockId}` entries. A full interrogation adds three entries for
the Cartel Heist (`0xcab3254f`):

    0xf452267f  0xd27a069b  0xfa0ce8b8

`fix` appends whichever of those are missing and re-encodes the save (LZ4,
AES-256-CTR, header checksum, SHA-256 trailer, LARP sidecar and manifest).
Every other block is left byte-for-byte unchanged, and the tool checks that
before writing.

Found by diffing a partial-interrogation save against a replay of the same
mission with a full interrogation. Tested on one playthrough: the patched save
loaded and the heist was completed at 100%. The names behind the three hashes
are unknown.

## Use

Python 3.8+. No dependencies (`pip install cryptography` makes it faster).

Close the game and the launcher first.

    # one-time: read the save keys from a local copy of
    # https://github.com/alfizari/GTA-6-Save-decrypt
    python tool/nicolefix.py keys import path/to/gta6_save_tool.py

    python tool/nicolefix.py list
    python tool/nicolefix.py fix --from SARC0002

`list` shows each slot and whether it can be fixed. `fix` creates the first
free slot of `SARC0000`-`SARC0014` (or `--to SARC0007`) titled
"<original title> (Monty fix)". Add `--dry-run` to see what it would do.

The saves folder is auto-detected under
`%LOCALAPPDATA%\larp\data\<id>\saves\...` (also from WSL). Pass `--saves
<folder>` if it is elsewhere.

## Safety

- Existing saves are opened read-only. The tool refuses to write to a slot that exists.
- A source save must pass every checksum or it is rejected.
- It refuses when the Cartel Heist is not in preparation, or when The Missing
  Link is still available to play (then just play it). `--force` overrides.
- To undo, delete the new `SARCxxxx~...` folder with the game closed.
- Back up your saves folder anyway.

## Limits

- It cannot tell "The Missing Link done with a partial interrogation" from
  "The Missing Link not unlocked yet" while heist prep is under way. Only use
  it after you have finished that mission.
- Only ASAV version 2, storage mode 3 saves are supported.
- No key material is included in this repository; `tool/keys.json` is ignored by git.

`tool/savelib.py` is a standalone codec (decode, encode, slot folder hash,
sidecar, manifest, in-place block replacement) for other save tools to reuse.

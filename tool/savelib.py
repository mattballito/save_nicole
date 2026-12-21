"""GTA VI story save codec for LARP / VODKA containers (ASAV, storage mode 3).

Pure Python, no required dependencies. Uses the 'cryptography' package for AES
if it is installed, otherwise a slower built-in AES. Key material is NOT part of
this file: it is read from keys.json next to it (or the path in $GTA6_KEYS).
"""
import json, os, struct

M32 = 0xFFFFFFFF
HDR = 0x170
TAG = 32
_K = None


def _keys():
    global _K
    if _K is None:
        p = os.environ.get("GTA6_KEYS") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "keys.json")
        if not os.path.exists(p):
            raise SystemExit("No key file at %s - run:  nicolefix.py keys import <path/to/gta6_save_tool.py>" % p)
        d = json.load(open(p))
        _K = (bytes.fromhex(d["key"]), bytes.fromhex(d["counter"]), tuple(d["inner"]), tuple(d["outer"]))
    return _K


# ---------------------------------------------------------------- hashes
def joaat_signed(data, seed=0):
    x = seed & M32
    for c in data:
        x = (x + (c - 256 if c > 127 else c)) & M32
        x = (x + (x << 10)) & M32
        x ^= x >> 6
    x = (x + (x << 3)) & M32
    x ^= x >> 11
    return (x + (x << 15)) & M32


def joaat(name):
    return joaat_signed(name.lower().encode("ascii"))


def fnv1a64(b):
    h = 0xCBF29CE484222325
    for c in b:
        h = ((h ^ c) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def slot_folder(slot):
    """Container folder name LARP uses for a slot, e.g. SARC0003~<fnv1a64>."""
    return "%s~%016x" % (slot, fnv1a64(slot.encode("ascii")))


_K256 = None


def _k256():
    global _K256
    if _K256 is None:
        ps, n = [], 2
        while len(ps) < 64:
            if all(n % p for p in ps):
                ps.append(n)
            n += 1
        _K256 = [int((p ** (1.0 / 3) % 1) * 2 ** 32) for p in ps]
        import hashlib  # self-check of the derived constants and the compress function
        st = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
        blk = b"abc" + b"\x80" + b"\0" * 52 + (24).to_bytes(8, "big")
        got = b"".join(x.to_bytes(4, "big") for x in _compress(st, blk))
        assert got == hashlib.sha256(b"abc").digest(), "SHA-256 self-check failed"
    return _K256


def _compress(state, block):
    K = _K256
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        x, y = w[i - 15], w[i - 2]
        s0 = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3)
        s1 = ((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & M32)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        S1 = (((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7))) & M32
        t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[i] + w[i]) & M32
        S0 = (((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10))) & M32
        t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) & M32
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & M32, c, b, a, (t1 + t2) & M32
    return [(x + y) & M32 for x, y in zip(state, (a, b, c, d, e, f, g, h))]


def _sha_resume(state, msg):
    _k256()
    total = 64 + len(msg)
    p = bytes(msg) + b"\x80" + b"\0" * ((55 - total) % 64) + (total * 8).to_bytes(8, "big")
    st = list(state)
    for i in range(0, len(p), 64):
        st = _compress(st, p[i:i + 64])
    return b"".join(x.to_bytes(4, "big") for x in st)


def save_tag(covered):
    _, _, inner, outer = _keys()
    return _sha_resume(outer, _sha_resume(inner, covered))


# ---------------------------------------------------------------- cipher
def _aes_tables():
    sb = [0] * 256
    p = q = 1
    while True:  # generate the S-box from the field inverse + affine map
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1; q ^= q << 2; q ^= q << 4; q &= 0xFF
        if q & 0x80: q ^= 0x09
        x = q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4))
        sb[p] = (x ^ 0x63) & 0xFF
        if p == 1: break
    sb[0] = 0x63
    xt = lambda a: ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1
    t0 = [(xt(v) << 24) | (v << 16) | (v << 8) | (xt(v) ^ v) for v in sb]
    rot = lambda w, n: ((w >> n) | (w << (32 - n))) & M32
    return sb, t0, [rot(w, 8) for w in t0], [rot(w, 16) for w in t0], [rot(w, 24) for w in t0]


def _aes_ctr_py(key, iv, data):
    sb, T0, T1, T2, T3 = _aes_tables()
    w = list(struct.unpack(">8I", key))
    rc = 1
    for i in range(8, 60):
        t = w[i - 1]
        if i % 8 == 0:
            t = ((t << 8) | (t >> 24)) & M32
            t = (sb[t >> 24] << 24) | (sb[(t >> 16) & 255] << 16) | (sb[(t >> 8) & 255] << 8) | sb[t & 255]
            t ^= rc << 24; rc = ((rc << 1) ^ 0x1B) & 0xFF if rc & 0x80 else rc << 1
        elif i % 8 == 4:
            t = (sb[t >> 24] << 24) | (sb[(t >> 16) & 255] << 16) | (sb[(t >> 8) & 255] << 8) | sb[t & 255]
        w.append(w[i - 8] ^ t)
    ctr_i = int.from_bytes(iv, "big")
    out = bytearray()
    for _ in range(0, len(data), 16):
        a, b, c, d = struct.unpack(">4I", ctr_i.to_bytes(16, "big"))
        ctr_i = (ctr_i + 1) & ((1 << 128) - 1)
        a ^= w[0]; b ^= w[1]; c ^= w[2]; d ^= w[3]
        for r in range(4, 56, 4):
            a, b, c, d = (T0[a >> 24] ^ T1[(b >> 16) & 255] ^ T2[(c >> 8) & 255] ^ T3[d & 255] ^ w[r],
                          T0[b >> 24] ^ T1[(c >> 16) & 255] ^ T2[(d >> 8) & 255] ^ T3[a & 255] ^ w[r + 1],
                          T0[c >> 24] ^ T1[(d >> 16) & 255] ^ T2[(a >> 8) & 255] ^ T3[b & 255] ^ w[r + 2],
                          T0[d >> 24] ^ T1[(a >> 16) & 255] ^ T2[(b >> 8) & 255] ^ T3[c & 255] ^ w[r + 3])
        f = lambda p, q, r_, s_, k: ((sb[p >> 24] << 24) | (sb[(q >> 16) & 255] << 16) | (sb[(r_ >> 8) & 255] << 8) | sb[s_ & 255]) ^ k
        out += struct.pack(">4I", f(a, b, c, d, w[56]), f(b, c, d, a, w[57]), f(c, d, a, b, w[58]), f(d, a, b, c, w[59]))
    return bytes(x ^ y for x, y in zip(data, out))


def ctr(data):
    key, iv, _, _ = _keys()
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError:
        return _aes_ctr_py(key, iv, bytes(data))
    c = Cipher(algorithms.AES(key), modes.CTR(iv)).encryptor()
    return c.update(bytes(data)) + c.finalize()


# ---------------------------------------------------------------- LZ4 block
def lz4_decompress(s):
    o = bytearray()
    i, n = 0, len(s)
    while i < n:
        t = s[i]; i += 1
        L = t >> 4
        if L == 15:
            while True:
                b = s[i]; i += 1; L += b
                if b != 255: break
        o += s[i:i + L]; i += L
        if i >= n: break
        off = s[i] | (s[i + 1] << 8); i += 2
        m = t & 15
        if m == 15:
            while True:
                b = s[i]; i += 1; m += b
                if b != 255: break
        m += 4
        if off == 0 or off > len(o):
            raise ValueError("bad LZ4 offset")
        st = len(o) - off
        if off >= m:
            o += o[st:st + m]
        else:
            for k in range(m): o.append(o[st + k])
    return bytes(o)


def lz4_compress(src):
    n = len(src)
    out = bytearray()

    def ln(v):
        while v >= 255:
            out.append(255); v -= 255
        out.append(v)
    anchor = i = 0
    end, limit, ht = n - 5, n - 12, {}
    while i < limit:
        key = src[i:i + 4]
        ref = ht.get(key); ht[key] = i
        if ref is None or i - ref > 0xFFFF:
            i += 1; continue
        j, r = i + 4, ref + 4
        while j + 32 <= end and src[j:j + 32] == src[r:r + 32]:
            j += 32; r += 32
        while j < end and src[j] == src[r]:
            j += 1; r += 1
        L, ml = i - anchor, j - i - 4
        out.append((min(L, 15) << 4) | min(ml, 15))
        if L >= 15: ln(L - 15)
        out += src[anchor:i]
        out += struct.pack("<H", i - ref)
        if ml >= 15: ln(ml - 15)
        i = anchor = j
    L = n - anchor
    out.append(min(L, 15) << 4)
    if L >= 15: ln(L - 15)
    out += src[anchor:]
    return bytes(out)


# ---------------------------------------------------------------- ASAV
def header_checksum(h):
    b = bytearray(h[:HDR]); b[0x160:0x164] = b"\0\0\0\0"
    return joaat_signed(bytes(b), 0x4BF672ED)


def parse_header(raw):
    if raw[:4] != b"ASAV":
        raise ValueError("not an ASAV save")
    ver, kind, mode, flags, hsz, clear, decoded = struct.unpack_from("<7I", raw, 4)
    return dict(version=ver, kind=kind, mode=mode, flags=flags, header_size=hsz, clear=clear, decoded=decoded,
                timestamp=struct.unpack_from("<Q", raw, 0x20)[0],
                title=raw[0x28:0x128].decode("utf-16-le", "replace").split("\0")[0],
                slot=raw[0x128:0x160].split(b"\0")[0].decode("ascii", "replace"),
                checksum=struct.unpack_from("<I", raw, 0x160)[0], stored=struct.unpack_from("<I", raw, 0x168)[0])


def decode(raw):
    """ASAV bytes -> (JSAV bytes, checks dict). Raises if any check fails."""
    h = parse_header(raw)
    if h["header_size"] != HDR or h["flags"] != 0x180 or h["mode"] != 3:
        raise ValueError("unsupported ASAV (header 0x%X, flags 0x%X, mode %d)" % (h["header_size"], h["flags"], h["mode"]))
    end = h["stored"]
    ck = dict(header=h["checksum"] == header_checksum(raw), length=end == len(raw))
    ck["tag"] = save_tag(raw[:end - TAG]) == raw[end - TAG:end]
    plain = ctr(raw[HDR:end - TAG])
    pad = plain[-1]
    ck["padding"] = 1 <= pad <= 16 and plain[-pad:] == bytes([pad]) * pad
    comp = plain[:-pad]
    ck["clear"] = HDR + len(comp) == h["clear"]
    jsav = lz4_decompress(comp)
    ck["decoded"] = HDR + len(jsav) == h["decoded"]
    ck["jsav"] = jsav[:4] == b"JSAV"
    if not all(ck.values()):
        raise ValueError("save failed checks: %s" % ck)
    return jsav, ck


def encode(jsav, template, slot=None, title=None, timestamp=None):
    """JSAV bytes + an original ASAV as header template -> new ASAV bytes."""
    comp = lz4_compress(jsav)
    assert lz4_decompress(comp) == jsav
    pad = 16 - len(comp) % 16
    ct = ctr(comp + bytes([pad]) * pad)
    h = bytearray(template[:HDR])
    if slot is not None:
        b = slot.encode("ascii"); h[0x128:0x160] = b + b"\0" * (0x38 - len(b))
    if title is not None:
        b = title.encode("utf-16-le")[:0xFE]; h[0x28:0x128] = b + b"\0" * (0x100 - len(b))
    if timestamp is not None:
        struct.pack_into("<Q", h, 0x20, timestamp)
    struct.pack_into("<I", h, 0x18, HDR + len(comp))
    struct.pack_into("<I", h, 0x1C, HDR + len(jsav))
    struct.pack_into("<I", h, 0x168, HDR + len(ct) + TAG)
    struct.pack_into("<I", h, 0x160, header_checksum(h))
    body = bytes(h) + ct
    return body + save_tag(body)


def sidecar(f0):
    """The 296-byte 'Save Game Header' (file '1') LARP requires next to file '0'."""
    f1 = bytearray(0x128)
    struct.pack_into("<II", f1, 0, 6, len(f0))
    struct.pack_into("<I", f1, 8, joaat_signed(f0))
    f1[0x10:0x18] = f0[0x20:0x28]
    f1[0x18:0x1C] = f0[0x154:0x158]
    f1[0x1C:0x20] = f0[0x18:0x1C]
    f1[0x20:0x24] = f0[0x1C:0x20]
    f1[0x24:0x124] = f0[0x28:0x128]
    x = 0
    for a, b in ((0x10, 0x18), (0x24, 0x124), (0x18, 0x1C), (0x1C, 0x20), (0x20, 0x24), (0x08, 0x0C)):
        x = joaat_signed(bytes(f1[a:b]), x)
    struct.pack_into("<I", f1, 0x0C, x)
    return bytes(f1)


def manifest(slot):
    out = b""
    for s in (slot, slot, "Save Game Data", "Save Game Header"):
        b = s.encode("ascii"); out += struct.pack("<I", len(b)) + b
    return out


# ---------------------------------------------------------------- JSAV
def jsav_blocks(jsav):
    """[(kind, hash, offset, size)] from the JSAV v3 index."""
    magic, ver, nc, ns = struct.unpack_from("<4sIII", jsav, 0)
    if magic != b"JSAV" or ver != 3:
        raise ValueError("not JSAV v3")
    out = []
    for k in range(nc + ns):
        hh, fl, z, off, sz = struct.unpack_from("<5I", jsav, 16 + 20 * k)
        out.append(("code" if k < nc else "script", hh, off, sz))
    return out


def jsav_replace_block(jsav, block_hash, new_bytes):
    """Replace one block's bytes in place, shifting later index offsets. Nothing else changes."""
    bl = jsav_blocks(jsav)
    k = [i for i, b in enumerate(bl) if b[1] == block_hash]
    if len(k) != 1:
        raise ValueError("block %08x not found exactly once" % block_hash)
    k = k[0]
    _, _, off, sz = bl[k]
    delta = len(new_bytes) - sz
    body_end = len(jsav.rstrip(b"\0"))
    out = bytearray(jsav[:off] + new_bytes + jsav[off + sz:body_end])
    struct.pack_into("<I", out, 16 + 20 * k + 16, len(new_bytes))
    for i, b in enumerate(bl):
        if b[2] > off:
            struct.pack_into("<I", out, 16 + 20 * i + 12, b[2] + delta)
    out += b"\0" * (16 - len(out) % 16)
    return bytes(out)

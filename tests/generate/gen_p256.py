# Generates ../p256_reference_tests.nv from reference_tests.nv.in.
# Run with `python3 -I gen_p256.py`, then `novo fmt ../p256_reference_tests.nv`.
#
# Every expected value is produced by OpenSSL (through the `cryptography`
# package) or, for the deterministic ECDSA nonce, by an RFC 6979
# transcription in this file that is first checked against RFC 6979
# appendix A.2.5's published signatures and against OpenSSL's verifier.
# The point arithmetic of reference.py is checked against OpenSSL's too.
import os, sys, random, hmac, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import P, N, B, GX, GY, mul, on_curve
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature

C = ec.SECP256R1()
be = lambda v: v.to_bytes(32, 'big')
H = lambda b: b.hex()

def pub(d):
    n = ec.derive_private_key(d, C).public_key().public_numbers()
    assert mul(d, (GX, GY)) == (n.x, n.y)
    return n.x, n.y

def ecdh(d, x, y):
    k = ec.derive_private_key(d, C)
    q = ec.EllipticCurvePublicNumbers(x, y, C).public_key()
    return k.exchange(ec.ECDH(), q)

def rfc6979_k(d, h1):
    z = int.from_bytes(h1, 'big')
    z2 = z - N if z >= N else z
    bx = be(d) + be(z2)
    V = b'\x01' * 32; K = b'\x00' * 32
    mac = lambda k, m: hmac.new(k, m, hashlib.sha256).digest()
    K = mac(K, V + b'\x00' + bx); V = mac(K, V)
    K = mac(K, V + b'\x01' + bx); V = mac(K, V)
    while True:
        V = mac(K, V)
        k = int.from_bytes(V, 'big')
        if 1 <= k < N:
            yield k
        K = mac(K, V + b'\x00'); V = mac(K, V)

def sign(d, h1):
    z = int.from_bytes(h1, 'big')
    for k in rfc6979_k(d, h1):
        r = mul(k, (GX, GY))[0] % N
        if r == 0: continue
        s = pow(k, -1, N) * (z + r * d) % N
        if s == 0: continue
        return r, s

def ossl_verify(x, y, h1, r, s):
    q = ec.EllipticCurvePublicNumbers(x, y, C).public_key()
    try:
        q.verify(utils.encode_dss_signature(r, s), h1, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
        return True
    except InvalidSignature:
        return False

# RFC 6979 appendix A.2.5, P-256 with SHA-256
d0 = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721
assert pub(d0) == (0x60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6,
                   0x7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299)
for msg, r, s in [(b"sample", 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716,
                              0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8),
                  (b"test",   0xF1ABB023518351CD71D881567B1EA663ED3EFCF6C5132B354F28D3B0B7D38367,
                              0x019F4113742A2B14BD25926B49C649155F267E60D3814B4C0CC84250E46F0083)]:
    h = hashlib.sha256(msg).digest()
    assert sign(d0, h) == (r, s), "RFC 6979 transcription disagrees with the RFC"
    assert ossl_verify(*pub(d0), h, r, s)

random.seed(256)
rb = lambda: random.randrange(1, N)
# -- key pairs
scalars = [1, 2, 3, N - 1, N - 2, 2**255, 2**128, 0xffffffff, (N - 1) // 2] + [rb() for _ in range(31)]
keys = [(d, *pub(d)) for d in scalars]
# -- ecdh
ecdh_rows = []
for i in range(30):
    a, b = rb(), rb()
    bx, by = pub(b)
    ecdh_rows.append((a, bx, by, ecdh(a, bx, by)))
for a in (1, N - 1):
    bx, by = pub(rb())
    ecdh_rows.append((a, bx, by, ecdh(a, bx, by)))
# -- validate
val_rows = []
for _ in range(8):
    x, y = pub(rb()); val_rows.append((x, y, "ok"))
val_rows.append((GX, GY, "ok"))
x, y = pub(rb())
for dy in (1, -1, 2):
    assert not on_curve(x, (y + dy) % P); val_rows.append((x, (y + dy) % P, "off"))
val_rows.append((x, (P - y) % P, "ok"))                      # the negation is on the curve
# a point with a small x, so that x + p still fits in 256 bits
sx = 1
while True:
    rhs = (sx**3 - 3 * sx + B) % P
    sy = pow(rhs, (P + 1) // 4, P)
    if sy * sy % P == rhs: break
    sx += 1
assert sx + P < 2**256 and on_curve(sx, sy)
val_rows.append((sx, sy, "ok"))
val_rows.append((sx + P, sy, "off"))                         # x + p: the same point, not canonical
val_rows.append((0, 0, "inf"))
val_rows.append((1, 1, "off"))
val_rows.append((0, 1, "off"))
val_rows.append((P - 1, P - 1, "off"))
val_rows.append((2**256 - 1, 2**256 - 1, "off"))
# -- sign
sign_rows = []
for i in range(40):
    d = rb(); msg = random.randbytes(random.randrange(0, 80))
    h = hashlib.sha256(msg).digest()
    r, s = sign(d, h)
    assert ossl_verify(*pub(d), h, r, s)
    sign_rows.append((d, h, be(r) + be(s)))
for msg in (b"sample", b"test"):
    h = hashlib.sha256(msg).digest(); r, s = sign(d0, h)
    sign_rows.append((d0, h, be(r) + be(s)))
# digests at and above n, and the extreme scalars: the reduction of z
for h in (be(N), be(N + 1), be(N - 1), be(2**256 - 1), b"\x00" * 32):
    for d in (1, N - 1, rb()):
        r, s = sign(d, h)
        assert ossl_verify(*pub(d), h, r, s)
        sign_rows.append((d, h, be(r) + be(s)))
# -- verify (signatures made by OpenSSL, so not by this package's nonce)
ver_rows = []
def vrow(x, y, h, r, s, want):
    assert ossl_verify(x, y, h, r, s) == want if (0 < r < N and 0 < s < N) else not want
    ver_rows.append((x, y, h, be(r) + be(s) if r < 2**256 and s < 2**256 else None, want))
for i in range(12):
    d = rb(); x, y = pub(d); h = hashlib.sha256(random.randbytes(40)).digest()
    r, s = utils.decode_dss_signature(ec.derive_private_key(d, C).sign(h, ec.ECDSA(utils.Prehashed(hashes.SHA256()))))
    vrow(x, y, h, r, s, True)
    vrow(x, y, h, r, N - s, True)                     # the high-s twin verifies
    rr = r ^ (1 << random.randrange(250)); rr = rr if 0 < rr < N else r + 0
    if rr != r: vrow(x, y, h, rr, s, False)
    ss = s ^ (1 << random.randrange(250))
    if 0 < ss < N and ss != s: vrow(x, y, h, r, ss, False)
    h2 = bytearray(h); h2[random.randrange(32)] ^= 1 << random.randrange(8)
    vrow(x, y, bytes(h2), r, s, False)
    x2, y2 = pub(rb()); vrow(x2, y2, h, r, s, False)  # another key
    vrow(x, y, h, 0, s, False); vrow(x, y, h, r, 0, False)
    vrow(x, y, h, N, s, False); vrow(x, y, h, r, N, False)
    vrow(x, y, h, r + N if r + N < 2**256 else N + 1, s, False)
    vrow(x, y, h, s, r, False)
# the RFC 6979 signatures verify
for msg, r, s in [(b"sample", 0xEFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716, 0xF7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8)]:
    vrow(*pub(d0), hashlib.sha256(msg).digest(), r, s, True)

def flat(rows, n):
    out = []
    for r in rows:
        for v in r:
            out.append(v)
    return out

def hx(v):
    if isinstance(v, bool): return "1" if v else "0"
    if isinstance(v, int): return be(v).hex()
    if isinstance(v, bytes): return v.hex()
    return v

def table(name, rows, stride):
    cells = [hx(v) for r in rows for v in r]
    assert len(cells) == stride * len(rows)
    lines = ["fn %s() -> [Str]" % name, "    ["]
    for k in range(0, len(cells), stride):
        lines.append("        " + ", ".join('"%s"' % c for c in cells[k:k+stride]) + ",")
    lines += ["    ]", ""]
    return "\n".join(lines)

ver_rows = [r for r in ver_rows if r[3] is not None]
head = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'reference_tests.nv.in')).read()
body = head + "\n" + table("key_table", keys, 3) + "\n" + table("ecdh_table", ecdh_rows, 4) \
     + "\n" + table("validate_table", val_rows, 3) + "\n" + table("sign_table", sign_rows, 3) \
     + "\n" + table("verify_table", ver_rows, 5)
open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'p256_reference_tests.nv'), 'w').write(body)
print(len(keys), len(ecdh_rows), len(val_rows), len(sign_rows), len(ver_rows))

# consts.py — checks the numbers in src/p256const.nv against OpenSSL.
# Run with `python3 -I consts.py`; it prints "ok" or fails.
import os, sys, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import P, N, B, GX, GY
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import serialization as s
k = ec.derive_private_key(1, ec.SECP256R1()).public_key().public_numbers()
assert (k.x, k.y) == (GX, GY)
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', 'src', 'p256const.nv')).read()
def limbs(v): return [(v >> (28 * i)) & (2**28 - 1) for i in range(10)]
for name, v in [('curve_b', B), ('base_x', GX), ('base_y', GY)]:
    m = re.search(r'fn %s\(\) -> \[Int\]\n    (\[.*\])' % name, src)
    assert eval(m.group(1)) == limbs(v), name
R = 2**280
for name, m in [('prime', P), ('order', N)]:
    blk = src[src.index('fn %s()' % name):]
    blk = blk[:blk.index('exp:') + 200]
    ls = [eval(x) for x in re.findall(r'(\[[0-9, ]+\])', blk)]
    assert ls[0] == limbs(m)
    assert int(re.search(r'ninv: (\d+)', blk).group(1)) == (-pow(m, -1, 2**28)) % 2**28
    assert ls[1] == limbs(R * R % m) and ls[2] == limbs(R % m) and ls[3] == limbs(m - 2)
print("ok")

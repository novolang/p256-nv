# Generates ../p256mod_tests.nv from mod_tests.nv.in: the Montgomery
# arithmetic against Python integers, modulo p and modulo n.
# Run with `python3 -I gen_mod.py`, then `novo fmt ../p256mod_tests.nv`.
import os, sys, random
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from reference import P, N
random.seed(28)
be = lambda v: v.to_bytes(32, 'big').hex()
def rows(m):
    edge = [0, 1, 2, m - 1, m - 2, (m - 1) // 2, 2**255 % m, 2**224 % m, 2**280 % m, 2**256 - 2**224 % m if False else 3]
    els = edge + [random.randrange(m) for _ in range(22)]
    out = []
    for i, a in enumerate(els):
        b = els[(i * 5 + 3) % len(els)]
        inv = pow(a, m - 2, m) if a else 0
        out.append((a, b, (a + b) % m, (a - b) % m, a * b % m, inv))
    return out
def table(name, m):
    r = rows(m)
    lines = ["fn %s() -> [Str]" % name, "    ["]
    for row in r:
        lines.append("        " + ", ".join('"%s"' % be(v) for v in row) + ",")
    lines += ["    ]", ""]
    return "\n".join(lines)
here = os.path.dirname(os.path.abspath(__file__))
body = open(os.path.join(here, 'mod_tests.nv.in')).read() + "\n" + table("prime_table", P) + "\n" + table("order_table", N)
open(os.path.join(here, '..', 'p256mod_tests.nv'), 'w').write(body)

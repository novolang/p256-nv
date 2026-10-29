# reference.py — P-256 over Python integers, written from FIPS 186-4 D.1.2.3
# and the complete formulas of Renes, Costello and Batina (2015), algorithms
# 4 and 6, a = -3.  The generators check it against OpenSSL (through the
# `cryptography` package) before they write a single expected value.
P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def add(Pt, Q):
    X1, Y1, Z1 = Pt; X2, Y2, Z2 = Q
    m = lambda a, b: a * b % P
    t0 = m(X1, X2); t1 = m(Y1, Y2); t2 = m(Z1, Z2)
    t3 = (X1 + Y1) % P; t4 = (X2 + Y2) % P; t3 = m(t3, t4)
    t4 = (t0 + t1) % P; t3 = (t3 - t4) % P; t4 = (Y1 + Z1) % P
    X3 = (Y2 + Z2) % P; t4 = m(t4, X3); X3 = (t1 + t2) % P
    t4 = (t4 - X3) % P; X3 = (X1 + Z1) % P; Y3 = (X2 + Z2) % P
    X3 = m(X3, Y3); Y3 = (t0 + t2) % P; Y3 = (X3 - Y3) % P
    Z3 = m(B, t2); X3 = (Y3 - Z3) % P; Z3 = (X3 + X3) % P
    X3 = (X3 + Z3) % P; Z3 = (t1 - X3) % P; X3 = (t1 + X3) % P
    Y3 = m(B, Y3); t1 = (t2 + t2) % P; t2 = (t1 + t2) % P
    Y3 = (Y3 - t2) % P; Y3 = (Y3 - t0) % P; t1 = (Y3 + Y3) % P
    Y3 = (t1 + Y3) % P; t1 = (t0 + t0) % P; t0 = (t1 + t0) % P
    t0 = (t0 - t2) % P; t1 = m(t4, Y3); t2 = m(t0, Y3)
    Y3 = m(X3, Z3); Y3 = (Y3 + t2) % P; X3 = m(t3, X3)
    X3 = (X3 - t1) % P; Z3 = m(t4, Z3); t1 = m(t3, t0)
    Z3 = (Z3 + t1) % P
    return (X3, Y3, Z3)

def dbl(Pt):
    X, Y, Z = Pt
    m = lambda a, b: a * b % P
    t0 = m(X, X); t1 = m(Y, Y); t2 = m(Z, Z); t3 = m(X, Y)
    t3 = (t3 + t3) % P; Z3 = m(X, Z); Z3 = (Z3 + Z3) % P
    Y3 = m(B, t2); Y3 = (Y3 - Z3) % P; X3 = (Y3 + Y3) % P
    Y3 = (X3 + Y3) % P; X3 = (t1 - Y3) % P; Y3 = (t1 + Y3) % P
    Y3 = m(X3, Y3); X3 = m(X3, t3); t3 = (t2 + t2) % P
    t2 = (t2 + t3) % P; Z3 = m(B, Z3); Z3 = (Z3 - t2) % P
    Z3 = (Z3 - t0) % P; t3 = (Z3 + Z3) % P; Z3 = (Z3 + t3) % P
    t3 = (t0 + t0) % P; t0 = (t3 + t0) % P; t0 = (t0 - t2) % P
    t0 = m(t0, Z3); Y3 = (Y3 + t0) % P; t0 = m(Y, Z)
    t0 = (t0 + t0) % P; Z3 = m(t0, Z3); X3 = (X3 - Z3) % P
    Z3 = m(t0, t1); Z3 = (Z3 + Z3) % P; Z3 = (Z3 + Z3) % P
    return (X3, Y3, Z3)

INF = (0, 1, 0)

def affine(Pt):
    X, Y, Z = Pt
    if Z == 0: return None
    zi = pow(Z, P - 2, P)
    return (X * zi % P, Y * zi % P)

def mul(k, pt_affine):
    Q = (pt_affine[0], pt_affine[1], 1)
    acc = INF
    for i in range(255, -1, -1):
        acc = dbl(acc)
        if (k >> i) & 1: acc = add(acc, Q)
    return affine(acc)

def on_curve(x, y):
    return x < P and y < P and (y * y - (x * x * x - 3 * x + B)) % P == 0

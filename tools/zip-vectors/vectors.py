import zlib, sys, base64

M = (1 << 64) - 1
class Rng:
    def __init__(s, seed): s.s = seed & M
    def next(s):
        s.s = (s.s + 0x9E3779B97F4A7C15) & M
        z = s.s
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & M
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & M
        return z ^ (z >> 31)

def ctz(v):
    if v == 0: return 64
    return (v & -v).bit_length() - 1

# Must match gen_data() in test_zip.cpp.
def gen(seed, n):
    r = Rng(seed)
    out = bytearray()
    while len(out) < n:
        v = r.next()
        kind = v % 8
        if kind < 3 and out:
            d = 1 + r.next() % min(len(out), 32768)
            ln = 3 + (v >> 8) % 200
            for _ in range(ln): out.append(out[-d])
        elif kind < 7:
            for _ in range(1 + (v >> 8) % 24): out.append(97 + min(ctz(r.next()), 25))
        else:
            for _ in range(1 + (v >> 8) % 8): out.append(r.next() & 0xFF)
    return bytes(out[:n])

def deflate(data, level, strategy=zlib.Z_DEFAULT_STRATEGY):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 9, strategy)
    return c.compress(data) + c.flush()

if __name__ == '__main__':
    for n in (20000, 50000, 100000, 200000):
        d = gen(1, n)
        print(n, len(deflate(d, 9)), len(deflate(d, 1)), len(deflate(d, 6, zlib.Z_FIXED)))

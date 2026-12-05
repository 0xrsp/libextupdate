# Emits the test vector table for tests/test_zip.cpp (paste between the GENERATED markers).
import zlib, base64, importlib.util, sys
spec = importlib.util.spec_from_file_location('v', sys.argv[1]); v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)

def dfl(data, level, strategy=zlib.Z_DEFAULT_STRATEGY, mem=9):
    c = zlib.compressobj(level, zlib.DEFLATED, -15, mem, strategy)
    return c.compress(data) + c.flush()

def mixed(data):
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9)
    t = len(data) // 3
    return c.compress(data[:t]) + c.flush(zlib.Z_SYNC_FLUSH) + c.compress(data[t:2*t]) + c.flush(zlib.Z_FULL_FLUSH) + c.compress(data[2*t:]) + c.flush()

TEXT = b"The quick brown fox jumps over the lazy dog. " * 3
vecs = []  # (label, compressed, text or None, seed, n)
for lvl in (0, 1, 9):
    vecs.append((f"empty, level {lvl}", dfl(b"", lvl), b"", 0, 0))
vecs.append(("empty, fixed", dfl(b"", 6, zlib.Z_FIXED), b"", 0, 0))
vecs.append(("one byte", dfl(b"a", 9), b"a", 0, 0))
vecs.append(("text, level 9", dfl(TEXT, 9), TEXT, 0, 0))
vecs.append(("text, fixed", dfl(TEXT, 9, zlib.Z_FIXED), TEXT, 0, 0))
vecs.append(("text, level 0", dfl(TEXT, 0), TEXT, 0, 0))
gens = [("gen, level 9", 1, 60000, lambda d: dfl(d, 9)),
        ("gen, level 1", 2, 15000, lambda d: dfl(d, 1)),
        ("gen, fixed", 3, 12000, lambda d: dfl(d, 6, zlib.Z_FIXED)),
        ("gen, small blocks", 4, 12000, lambda d: dfl(d, 6, mem=1)),
        ("gen, level 0", 6, 1000, lambda d: dfl(d, 0)),
        ("gen, flushes", 7, 15000, mixed)]
for label, seed, n, f in gens:
    d = v.gen(seed, n)
    vecs.append((label, f(d), None, seed, n))

def b64lines(b, indent="      "):
    s = base64.b64encode(b).decode()
    return "\n".join(indent + '"' + s[i:i+112] + '"' for i in range(0, len(s), 112)) if s else indent + '""'

def cstr(b):
    return '"' + b.decode('ascii') + '"'

out = ["const DeflateVector k_vectors[] = {"]
for label, comp, text, seed, n in vecs:
    out.append(f'    {{ "{label}", {len(comp)},\n{b64lines(comp)},')
    out.append(f'      {cstr(text) if text is not None else "nullptr"}, {seed}, {n} }},')
out.append("};")
zipb = open(sys.argv[2], 'rb').read()
out.append(f"// `cmake -E tar cf x.zip --format=zip app-1.0` (libarchive): hello.txt, sub/data.bin = gen_data(5, 3000), empty/")
out.append(f"const u32 k_cmake_zip_len = {len(zipb)};")
out.append("const char k_cmake_zip[] =\n" + b64lines(zipb, "    ") + ";")
print("\n".join(out))
for label, comp, *_ in vecs: print(label, len(comp), file=sys.stderr)

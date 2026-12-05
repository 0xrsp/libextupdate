Generator for the embedded test vectors in `tests/test_zip.cpp` (between its GENERATED markers):

    python -I emit.py vectors.py <a zip made with `cmake -E tar cf x.zip --format=zip <folder>`> > vectors.inc

`vectors.py` is the deterministic data generator the tests re-run in C; `emit.py` deflates its output with zlib and
prints the C table.

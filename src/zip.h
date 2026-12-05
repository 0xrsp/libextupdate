#pragma once
// Raw DEFLATE (RFC 1951) decoding and ZIP archive structures (APPNOTE 6.3: end of central directory, zip64, central
// directory, local headers). Pure: no I/O, no <windows.h>. Every input byte is untrusted (a downloaded archive):
// malformed data fails with a message, never crashes, hangs or writes out of bounds.
#include "zc/vec.h"

namespace extup_detail {

// ---- inflate ----

// Receives decoded bytes in order, in chunks of any size. Return false to stop (inflate then fails with SINK_FAILED).
typedef bool (*InflateSink)(void* user, const u8* p, u32 n);

enum InflateStatus : u8 {
    INFLATE_OK,
    INFLATE_BAD_DATA,       // invalid block type, bad Huffman table, distance too far back, stored length mismatch ...
    INFLATE_TRUNCATED,      // input ended before the final block did
    INFLATE_TOO_BIG,        // would produce more than max_out bytes
    INFLATE_SINK_FAILED,
    INFLATE_NO_MEMORY,
};
const char* inflate_status_text(u8 status);

// Decodes one raw DEFLATE stream (no zlib / gzip wrapper) from in[0..in_len). Uses a bounded internal buffer (a few
// hundred KiB, freed before returning): output of any size is streamed to `sink`. Produces at most max_out bytes.
// out_len (may be null) gets the bytes produced; in_used (may be null) the input bytes consumed through the end of
// the final block (rounded up to a whole byte).
u8 inflate_raw(const u8* in, u64 in_len, u64 max_out, InflateSink sink, void* user, u64* out_len, u64* in_used);

// CRC-32 (IEEE 802.3, as in ZIP / gzip). Start with crc = 0; feed chunks in order.
u32 crc32_update(u32 crc, const void* p, u64 n);

// ---- zip ----

constexpr u32 ZIP_EOCD_SIZE = 22;
constexpr u32 ZIP_TAIL_MAX = 22 + 65535 + 20;      // EOCD + longest comment + zip64 locator: read this much tail
constexpr u32 ZIP64_EOCD_SIZE = 56;
constexpr u32 ZIP_LOCAL_HEADER_SIZE = 30;          // fixed part; name and extra field follow
constexpr u64 ZIP_MAX_CD_SIZE = 256ull << 20;      // larger central directories are refused
constexpr u64 ZIP_MAX_ENTRIES = 1u << 20;

struct ZipEnd {
    u64 cd_offset;          // central directory: archive offset, byte size, entry count
    u64 cd_size;
    u64 entry_count;
    bool need_zip64;        // a zip64 archive: read ZIP64_EOCD_SIZE bytes at zip64_offset, then zip_parse_zip64_end
    u64 zip64_offset;
};

// Finds the end of central directory record in `tail`, the last tail_len bytes of an archive of archive_size bytes
// (tail_len <= archive_size; read min(archive_size, ZIP_TAIL_MAX) bytes). Picks the last EOCD signature whose comment
// length matches the bytes after it. Multi-disk archives are refused. When the record says zip64 (0xFFFF /
// 0xFFFFFFFF fields) or carries a valid zip64 locator, need_zip64 / zip64_offset are set and the other fields stay
// unset until zip_parse_zip64_end. Otherwise the central directory must lie inside the archive.
bool zip_find_end(const u8* tail, u32 tail_len, u64 archive_size, ZipEnd* out, char* err, u32 cap);
// Parses the ZIP64_EOCD_SIZE bytes of the zip64 end of central directory record into `end` (clears need_zip64).
bool zip_parse_zip64_end(const u8* rec, u32 len, u64 archive_size, ZipEnd* end, char* err, u32 cap);

struct ZipEntry {
    u32 name;               // offset of the NUL-terminated name in ZipDir.names ('\' converted to '/')
    u32 name_len;
    u16 method;             // 0 stored, 8 deflate (others: zip_extract fails)
    u16 flags;              // general purpose bit flags (bit 0 / 6 / 13: encrypted)
    u32 crc32;
    u64 csize;              // compressed / uncompressed size (zip64 extra field applied)
    u64 usize;
    u64 local_offset;       // offset of the local file header in the archive
    bool is_dir;            // name ends with '/'
};

struct ZipDir {
    Vec<ZipEntry> entries;  // in central directory order
    Vec<char> names;
};

// Parses a whole central directory (cd_len bytes, entry_count entries as ZipEnd says). Every entry's local header
// offset and compressed size must fit inside the archive. Names must be valid UTF-8 without NUL and unique
// (case-insensitive). False with a message on anything malformed (the dir is then freed).
bool zip_parse_cd(const u8* cd, u64 cd_len, u64 entry_count, u64 archive_size, ZipDir* out, char* err, u32 cap);
void zip_free(ZipDir* z);
inline const char* zip_name(const ZipDir* z, const ZipEntry* e) { return z->names.data + e->name; }

// Archive offset of an entry's compressed data, from the first hdr_len (>= 30) bytes of its local header (read at
// e->local_offset): local_offset + 30 + name length + extra length. Checks signature, flags, method, sizes/CRC
// (unless bit 3 data descriptor is set), and (when expected_name != null) filename consistency with the CD.
bool zip_local_data_offset(const u8* hdr, u32 hdr_len, const ZipEntry* e, u64 archive_size, u64* data_offset, char* err,
                           u32 cap, const char* expected_name = nullptr);

// Decodes an entry's compressed bytes (exactly e->csize bytes from its data offset) to `sink`: stored or deflate,
// output must be at most `max_out` bytes and match e->usize and CRC-32. Encrypted entries are refused.
bool zip_extract(const ZipEntry* e, const u8* data, u64 data_len, u64 max_out, InflateSink sink, void* user, char* err,
                 u32 cap);

}  // namespace extup_detail

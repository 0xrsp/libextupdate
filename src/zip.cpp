// ZIP archive structures (APPNOTE 6.3): end of central directory, zip64 records, central directory, local headers,
// and entry extraction (stored / deflate with size, cap and CRC-32 checks).
#include "internal.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

namespace {

constexpr u32 SIG_LOCAL = 0x04034b50;
constexpr u32 SIG_CENTRAL = 0x02014b50;
constexpr u32 SIG_EOCD = 0x06054b50;
constexpr u32 SIG_ZIP64_EOCD = 0x06064b50;
constexpr u32 SIG_ZIP64_LOCATOR = 0x07064b50;
constexpr u32 CENTRAL_SIZE = 46;
constexpr u32 LOCATOR_SIZE = 20;
constexpr u16 ENCRYPTED_FLAGS = (u16)(1u | (1u << 6) | (1u << 13));

PRINTF_FMT(3, 4) bool fail(char* err, u32 cap, const char* fmt, ...) {
    if (err && cap) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return false;
}

PRINTF_FMT(4, 5) bool fail_free(ZipDir* z, char* err, u32 cap, const char* fmt, ...) {
    vec_free(&z->entries);
    vec_free(&z->names);
    if (err && cap) {
        va_list ap;
        va_start(ap, fmt);
        vsnprintf(err, cap, fmt, ap);
        va_end(ap);
    }
    return false;
}

u16 rd16(const u8* p) { return (u16)(p[0] | p[1] << 8); }
u32 rd32(const u8* p) { return p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24; }
u64 rd64(const u8* p) { return rd32(p) | (u64)rd32(p + 4) << 32; }

// a + b <= limit without overflow.
bool fits(u64 a, u64 b, u64 limit) { return a <= limit && b <= limit - a; }

// Strict UTF-8 (no overlong forms, surrogates or code points past U+10FFFF) without NUL.
bool valid_utf8(const u8* s, u32 n) {
    for (u32 i = 0; i < n;) {
        const u8 c = s[i];
        if (c == 0) return false;
        if (c < 0x80) {
            ++i;
            continue;
        }
        u32 len, cp;
        if (c >= 0xC2 && c <= 0xDF) len = 2, cp = c & 0x1F;
        else if (c >= 0xE0 && c <= 0xEF) len = 3, cp = c & 0x0F;
        else if (c >= 0xF0 && c <= 0xF4) len = 4, cp = c & 0x07;
        else return false;
        if (len > n - i) return false;
        for (u32 k = 1; k < len; ++k) {
            if ((s[i + k] & 0xC0) != 0x80) return false;
            cp = cp << 6 | (s[i + k] & 0x3F);
        }
        if ((len == 3 && cp < 0x800) || (len == 4 && (cp < 0x10000 || cp > 0x10FFFF)) || (cp >= 0xD800 && cp <= 0xDFFF))
            return false;
        i += len;
    }
    return true;
}

// Applies the zip64 extended information extra field (0x0001) of a central directory entry: it holds, in this
// order, only the fields whose 32-bit (16-bit for the disk) value is saturated.
bool apply_zip64_extra(const u8* x, u32 n, ZipEntry* e, u32* disk, char* err, u32 cap) {
    const bool need_u = e->usize == 0xFFFFFFFFu, need_c = e->csize == 0xFFFFFFFFu;
    const bool need_o = e->local_offset == 0xFFFFFFFFu, need_d = *disk == 0xFFFF;
    if (!need_u && !need_c && !need_o && !need_d) return true;
    for (u32 i = 0; i + 4 <= n;) {
        const u16 id = rd16(x + i), size = rd16(x + i + 2);
        if (size > n - i - 4) break;
        const u8* p = x + i + 4;
        i += 4 + size;
        if (id != 0x0001) continue;
        const u32 want = (need_u + need_c + need_o) * 8u + need_d * 4u;
        if (size < want) return fail(err, cap, "zip64 extra field too short");
        if (need_u) e->usize = rd64(p), p += 8;
        if (need_c) e->csize = rd64(p), p += 8;
        if (need_o) e->local_offset = rd64(p), p += 8;
        if (need_d) *disk = rd32(p);
        return true;
    }
    return fail(err, cap, "missing zip64 extra field");
}

struct ExtractSink {
    InflateSink sink;
    void* user;
    u32 crc;
};

bool extract_sink(void* user, const u8* p, u32 n) {
    ExtractSink* s = (ExtractSink*)user;
    s->crc = crc32_update(s->crc, p, n);
    return !s->sink || s->sink(s->user, p, n);
}

int cmp_zip_idx(void* ctx, const void* a, const void* b) {
    const ZipDir* z = (const ZipDir*)ctx;
    const u32 ia = *(const u32*)a;
    const u32 ib = *(const u32*)b;
    return path_cmp_ci(zip_name(z, &z->entries.data[ia]), zip_name(z, &z->entries.data[ib]));
}

}  // namespace

bool zip_find_end(const u8* tail, u32 tail_len, u64 archive_size, ZipEnd* out, char* err, u32 cap) {
    *out = {};
    if (!tail || tail_len > archive_size) return fail(err, cap, "invalid archive tail");
    if (tail_len < ZIP_EOCD_SIZE) return fail(err, cap, "not a zip archive (too short)");
    const u64 tail_start = archive_size - tail_len;
    u32 at = tail_len - ZIP_EOCD_SIZE;
    for (;; --at) {
        if (rd32(tail + at) == SIG_EOCD && rd16(tail + at + 20) == tail_len - at - ZIP_EOCD_SIZE) break;
        if (at == 0) return fail(err, cap, "not a zip archive (no end of central directory record)");
    }
    const u8* p = tail + at;
    const u16 disk = rd16(p + 4), cd_disk = rd16(p + 6), disk_entries = rd16(p + 8), entries = rd16(p + 10);
    const u32 cd_size = rd32(p + 12), cd_offset = rd32(p + 16);
    const bool saturated = disk == 0xFFFF || cd_disk == 0xFFFF || disk_entries == 0xFFFF || entries == 0xFFFF ||
                           cd_size == 0xFFFFFFFFu || cd_offset == 0xFFFFFFFFu;
    const bool has_loc = at >= LOCATOR_SIZE && rd32(p - LOCATOR_SIZE) == SIG_ZIP64_LOCATOR;
    if (saturated || has_loc) {
        if (!has_loc) return fail(err, cap, "zip64 end of central directory locator not found");
        const u8* loc = p - LOCATOR_SIZE;
        const u32 z_disk = rd32(loc + 4), disks = rd32(loc + 16);
        const u64 z_offset = rd64(loc + 8);
        if (saturated) {
            if (z_disk != 0 || disks > 1) return fail(err, cap, "multi-disk zip archives are not supported");
            if (!fits(z_offset, ZIP64_EOCD_SIZE, tail_start + at - LOCATOR_SIZE))
                return fail(err, cap, "invalid zip64 end of central directory offset");
            out->need_zip64 = true;
            out->zip64_offset = z_offset;
            return true;
        }
        // Non-saturated EOCD with a plausible Zip64 locator right before it: follow Zip64 so EOCD/Zip64 can't diverge.
        if (z_disk == 0 && disks <= 1 && fits(z_offset, ZIP64_EOCD_SIZE, tail_start + at - LOCATOR_SIZE)) {
            out->need_zip64 = true;
            out->zip64_offset = z_offset;
            return true;
        }
    }
    if (disk != 0 || cd_disk != 0 || disk_entries != entries)
        return fail(err, cap, "multi-disk zip archives are not supported");
    if (!fits(cd_offset, cd_size, tail_start + at)) return fail(err, cap, "central directory outside the archive");
    if (cd_size > ZIP_MAX_CD_SIZE || (u64)entries * CENTRAL_SIZE > cd_size)
        return fail(err, cap, "invalid central directory size");
    out->cd_offset = cd_offset;
    out->cd_size = cd_size;
    out->entry_count = entries;
    return true;
}

bool zip_parse_zip64_end(const u8* rec, u32 len, u64 archive_size, ZipEnd* end, char* err, u32 cap) {
    if (!rec || len < ZIP64_EOCD_SIZE || rd32(rec) != SIG_ZIP64_EOCD)
        return fail(err, cap, "invalid zip64 end of central directory record");
    const u64 rec_size = rd64(rec + 4);
    if (rec_size < ZIP64_EOCD_SIZE - 12) return fail(err, cap, "invalid zip64 end of central directory size");
    if (!fits(end->zip64_offset, 12, archive_size) || !fits(end->zip64_offset + 12, rec_size, archive_size))
        return fail(err, cap, "zip64 end of central directory extends past archive");
    const u32 disk = rd32(rec + 16), cd_disk = rd32(rec + 20);
    const u64 disk_entries = rd64(rec + 24), entries = rd64(rec + 32), cd_size = rd64(rec + 40), cd_offset = rd64(rec + 48);
    if (disk != 0 || cd_disk != 0 || disk_entries != entries)
        return fail(err, cap, "multi-disk zip archives are not supported");
    const u64 limit = end->zip64_offset < archive_size ? end->zip64_offset : archive_size;
    if (!fits(cd_offset, cd_size, limit)) return fail(err, cap, "central directory outside the archive");
    if (cd_size > ZIP_MAX_CD_SIZE || entries > ZIP_MAX_ENTRIES || entries * CENTRAL_SIZE > cd_size)
        return fail(err, cap, "invalid central directory size");
    end->cd_offset = cd_offset;
    end->cd_size = cd_size;
    end->entry_count = entries;
    end->need_zip64 = false;
    return true;
}

bool zip_parse_cd(const u8* cd, u64 cd_len, u64 entry_count, u64 archive_size, ZipDir* out, char* err, u32 cap) {
    *out = {};
    if (cd_len > ZIP_MAX_CD_SIZE || entry_count > ZIP_MAX_ENTRIES || entry_count * CENTRAL_SIZE > cd_len || (!cd && cd_len))
        return fail(err, cap, "invalid central directory size");
    // Validate first signature before reserving memory on malformed inputs.
    if (entry_count > 0 && rd32(cd) != SIG_CENTRAL)
        return fail(err, cap, "invalid central directory entry 0");
    const u64 est_names = cd_len - entry_count * CENTRAL_SIZE + entry_count;
    const u32 init_names = est_names < 65536 ? (u32)est_names : 65536u;
    if (!vec_reserve(&out->entries, (u32)entry_count) || (init_names && !vec_reserve(&out->names, init_names)))
        return fail_free(out, err, cap, "out of memory");
    u64 pos = 0;
    for (u64 i = 0; i < entry_count; ++i) {
        if (cd_len - pos < CENTRAL_SIZE || rd32(cd + pos) != SIG_CENTRAL)
            return fail_free(out, err, cap, "invalid central directory entry %llu", (unsigned long long)i);
        const u8* p = cd + pos;
        const u32 name_len = rd16(p + 28), extra_len = rd16(p + 30), comment_len = rd16(p + 32);
        if (cd_len - pos - CENTRAL_SIZE < (u64)name_len + extra_len + comment_len)
            return fail_free(out, err, cap, "central directory entry %llu is truncated", (unsigned long long)i);
        const u8* name = p + CENTRAL_SIZE;
        if (name_len == 0 || !valid_utf8(name, name_len))
            return fail_free(out, err, cap, "entry %llu has an invalid name", (unsigned long long)i);

        ZipEntry e = {};
        e.flags = rd16(p + 8);
        e.method = rd16(p + 10);
        e.crc32 = rd32(p + 16);
        e.csize = rd32(p + 20);
        e.usize = rd32(p + 24);
        e.local_offset = rd32(p + 42);
        u32 disk = rd16(p + 34);
        if (!apply_zip64_extra(name + name_len, extra_len, &e, &disk, err, cap)) {
            zip_free(out);
            return false;
        }
        if (disk != 0) return fail_free(out, err, cap, "multi-disk zip archives are not supported");
        if (!fits(e.local_offset, ZIP_LOCAL_HEADER_SIZE, archive_size) ||
            !fits(e.local_offset + ZIP_LOCAL_HEADER_SIZE, e.csize, archive_size))
            return fail_free(out, err, cap, "entry %llu lies outside the archive", (unsigned long long)i);

        e.name = out->names.count;
        e.name_len = name_len;
        e.is_dir = name[name_len - 1] == '/' || name[name_len - 1] == '\\';
        if (!vec_reserve(&out->names, out->names.count + name_len + 1))
            return fail_free(out, err, cap, "out of memory");
        char* dst = out->names.data + out->names.count;
        for (u32 k = 0; k < name_len; ++k) dst[k] = name[k] == '\\' ? '/' : (char)name[k];
        dst[name_len] = 0;
        out->names.count += name_len + 1;
        out->entries.data[out->entries.count++] = e;
        pos += CENTRAL_SIZE + name_len + extra_len + comment_len;
    }
    if (pos != cd_len) return fail_free(out, err, cap, "central directory size mismatch");

    // Reject duplicate entry names (case-insensitive) to prevent ZIP parser differentials.
    if (out->entries.count > 1) {
        Vec<u32> idx = {};
        if (!vec_reserve(&idx, out->entries.count)) return fail_free(out, err, cap, "out of memory");
        for (u32 i = 0; i < out->entries.count; ++i) idx.data[i] = i;
        idx.count = out->entries.count;
        qsort_s(idx.data, idx.count, sizeof(u32), cmp_zip_idx, out);
        for (u32 i = 0; i + 1 < idx.count; ++i) {
            const char* a = zip_name(out, &out->entries.data[idx.data[i]]);
            const char* b = zip_name(out, &out->entries.data[idx.data[i + 1]]);
            if (path_ieq(a, b)) {
                vec_free(&idx);
                return fail_free(out, err, cap, "duplicate zip entry \"%.200s\"", a);
            }
        }
        vec_free(&idx);
    }
    return true;
}

void zip_free(ZipDir* z) {
    vec_free(&z->entries);
    vec_free(&z->names);
}

bool zip_local_data_offset(const u8* hdr, u32 hdr_len, const ZipEntry* e, u64 archive_size, u64* data_offset, char* err,
                           u32 cap, const char* expected_name) {
    *data_offset = 0;
    if (!hdr || hdr_len < ZIP_LOCAL_HEADER_SIZE || rd32(hdr) != SIG_LOCAL)
        return fail(err, cap, "invalid local file header");
    const u16 lflags = rd16(hdr + 6);
    if (lflags & ENCRYPTED_FLAGS) return fail(err, cap, "encrypted zip entries are not supported");
    if (rd16(hdr + 8) != e->method) return fail(err, cap, "local file header does not match the central directory");
    if (!(lflags & 8u)) {
        const u32 lcrc = rd32(hdr + 14), lcsize = rd32(hdr + 18), lusize = rd32(hdr + 22);
        if (lcrc != e->crc32 || (lcsize != 0xFFFFFFFFu && lcsize != e->csize) ||
            (lusize != 0xFFFFFFFFu && lusize != e->usize))
            return fail(err, cap, "local file header does not match the central directory");
    }
    const u32 lname_len = rd16(hdr + 26), lextra_len = rd16(hdr + 28);
    if (expected_name) {
        if (lname_len != e->name_len) return fail(err, cap, "local file header name does not match the central directory");
        if (hdr_len >= ZIP_LOCAL_HEADER_SIZE + lname_len) {
            const u8* lname = hdr + ZIP_LOCAL_HEADER_SIZE;
            for (u32 k = 0; k < lname_len; ++k) {
                const char c = lname[k] == '\\' ? '/' : (char)lname[k];
                if (c != expected_name[k])
                    return fail(err, cap, "local file header name does not match the central directory");
            }
        }
    }
    if (!fits(e->local_offset, ZIP_LOCAL_HEADER_SIZE, archive_size)) return fail(err, cap, "invalid local header offset");
    const u64 start = e->local_offset + ZIP_LOCAL_HEADER_SIZE;
    const u32 extra = lname_len + lextra_len;
    if (!fits(start, extra, archive_size) || !fits(start + extra, e->csize, archive_size))
        return fail(err, cap, "entry data lies outside the archive");
    const u64 off = start + extra;
    *data_offset = off;
    return true;
}

bool zip_extract(const ZipEntry* e, const u8* data, u64 data_len, u64 max_out, InflateSink sink, void* user, char* err,
                 u32 cap) {
    if (e->flags & ENCRYPTED_FLAGS) return fail(err, cap, "encrypted zip entries are not supported");
    if (e->usize > max_out) return fail(err, cap, "entry uncompressed size exceeds limit");
    if (data_len < e->csize || (!data && e->csize)) return fail(err, cap, "entry data is truncated");
    ExtractSink s = { sink, user, 0 };
    if (e->method == 0) {
        if (e->csize != e->usize) return fail(err, cap, "stored entry sizes differ");
        for (u64 at = 0; at < e->csize;) {
            const u64 left = e->csize - at;
            const u32 n = left < (1u << 20) ? (u32)left : 1u << 20;
            if (!extract_sink(&s, data + at, n)) return fail(err, cap, "%s", inflate_status_text(INFLATE_SINK_FAILED));
            at += n;
        }
    } else if (e->method == 8) {
        u64 out_len = 0, used = 0;
        const u8 st = inflate_raw(data, e->csize, e->usize, extract_sink, &s, &out_len, &used);
        if (st != INFLATE_OK) return fail(err, cap, "%s", inflate_status_text(st));
        if (out_len != e->usize) return fail(err, cap, "entry decodes to %llu bytes, expected %llu",
                                             (unsigned long long)out_len, (unsigned long long)e->usize);
        if (used != e->csize) return fail(err, cap, "entry has data after its deflate stream");
    } else {
        return fail(err, cap, "unsupported compression method %u", e->method);
    }
    if (s.crc != e->crc32) return fail(err, cap, "CRC-32 mismatch");
    return true;
}

}  // namespace extup_detail

// Raw DEFLATE decoder (RFC 1951) and CRC-32. Table-driven Huffman decoding: a FAST_BITS lookup table resolves
// short codes in one step, longer ones go through the canonical-code slow path (as in stb_image's zlib decoder).
#include "zip.h"
#include <stdlib.h>
#include <string.h>

namespace extup_detail {

namespace {

constexpr u32 FAST_BITS = 10;
constexpr u32 FAST_MASK = (1u << FAST_BITS) - 1;
constexpr u32 WINDOW = 32768;
constexpr u32 OUT_CAP = 1u << 20;           // output buffer: the window plus bytes waiting to be flushed,
constexpr u32 OUT_MIN = 64u << 10;          // down to OUT_MIN for a small max_out
constexpr u32 OUT_SLACK = 258 + 8;          // room kept free for one match and 8-byte copy overshoot
constexpr u8 BAD_CODE = 0xFF;               // internal: no valid Huffman code (BAD_DATA, or TRUNCATED near the end)

struct Huffman {
    u16 fast[1u << FAST_BITS];  // (code length << 9) | symbol for codes of <= FAST_BITS bits; 0: longer / unused
    u32 maxcode[17];            // codes of each length end below this (left-aligned to 16 bits)
    u16 firstcode[16];          // first code / first sorted index of each length
    u16 firstsym[16];
    u16 count[16];
    u16 value[288];             // symbols in canonical order
};

// Bit reader over in[0..len). Past the end it shifts in zero bytes, counted in `pad` (bits): the stream overran
// its input once cnt < pad (padding bits consumed).
struct Bits {
    const u8* in;
    u64 len;
    u64 pos;
    u64 buf;
    u32 cnt;
    u32 pad;
};

struct State {
    Bits b;
    u8* out;                    // cap bytes; out[0..op) holds the recent output, out[0..sent) is already flushed
    u32 cap;
    u32 op;
    u32 sent;
    u64 total;                  // bytes passed to the sink
    u64 max_out;
    InflateSink sink;
    void* user;
    bool have_fixed;
    Huffman lit, dist, fixed_lit, fixed_dist;
};

const u16 LEN_BASE[29] = { 3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                           31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258 };
const u8 LEN_EXTRA[29] = { 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0 };
const u16 DIST_BASE[30] = { 1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                            193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577 };
const u8 DIST_EXTRA[30] = { 0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13 };
const u8 CLEN_ORDER[19] = { 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15 };

// Builds the decoding tables for code lengths lens[0..n) (each <= 15). Over-subscribed sets are invalid; incomplete
// ones only when allow_incomplete and they hold no code or a single 1-bit code (as zlib accepts).
bool huff_build(Huffman* h, const u8* lens, u32 n, bool allow_incomplete) {
    memset(h->count, 0, sizeof(h->count));
    memset(h->fast, 0, sizeof(h->fast));
    for (u32 i = 0; i < n; ++i) h->count[lens[i]]++;
    h->count[0] = 0;
    i32 left = 1;
    u32 used = 0;
    for (u32 len = 1; len < 16; ++len) {
        left = left * 2 - h->count[len];
        if (left < 0) return false;
        used += h->count[len];
    }
    if (left > 0 && !(allow_incomplete && (used == 0 || (used == 1 && h->count[1] == 1)))) return false;

    u32 code = 0, k = 0;
    u16 next[16];
    for (u32 len = 1; len < 16; ++len) {
        h->firstcode[len] = (u16)code;
        h->firstsym[len] = (u16)k;
        next[len] = (u16)code;
        code += h->count[len];
        h->maxcode[len] = code << (16 - len);
        code <<= 1;
        k += h->count[len];
    }
    h->maxcode[16] = 0x10000;
    for (u32 i = 0; i < n; ++i) {
        const u32 len = lens[i];
        if (!len) continue;
        const u32 c = next[len]++;
        h->value[h->firstsym[len] + (c - h->firstcode[len])] = (u16)i;
        if (len <= FAST_BITS) {
            const u16 e = (u16)((len << 9) | i);
            for (u32 j = __builtin_bitreverse16((u16)c) >> (16 - len); j <= FAST_MASK; j += 1u << len) h->fast[j] = e;
        }
    }
    return true;
}

// Codes longer than FAST_BITS (or invalid ones): returns (length << 9) | symbol, 0 for no valid code.
u32 huff_slow(const Huffman* h, u64 bits) {
    const u32 k = __builtin_bitreverse16((u16)bits);
    u32 s = FAST_BITS + 1;
    while (k >= h->maxcode[s]) ++s;
    if (s >= 16) return 0;
    const u32 idx = (k >> (16 - s)) - h->firstcode[s];
    if (idx >= h->count[s]) return 0;
    return (s << 9) | h->value[h->firstsym[s] + idx];
}

void refill_slow(Bits* b) {
    while (b->cnt <= 56) {
        u64 byte = 0;
        if (b->pos < b->len) byte = b->in[b->pos++];
        else b->pad += 8;
        b->buf |= byte << b->cnt;
        b->cnt += 8;
    }
}

// Ensures >= 56 bits in buf. False once the stream has consumed bits past the end of its input.
FORCE_INLINE bool refill(Bits* b) {
    if (b->len - b->pos >= 8) {
        u64 w;
        memcpy(&w, b->in + b->pos, 8);
        b->buf |= w << b->cnt;          // bits above cnt are the following input bytes: OR-ing them again is harmless
        b->pos += (63 - b->cnt) >> 3;
        b->cnt |= 56;
        return true;
    }
    if (b->cnt < b->pad) return false;
    refill_slow(b);
    return true;
}

FORCE_INLINE u32 take(Bits* b, u32 n) {
    const u32 v = (u32)b->buf & ((1u << n) - 1);
    b->buf >>= n;
    b->cnt -= n;
    return v;
}

// One symbol; -1 for an invalid code. Needs a refilled reader.
FORCE_INLINE i32 decode(Bits* b, const Huffman* h) {
    u32 e = h->fast[b->buf & FAST_MASK];
    if (!e) {
        e = huff_slow(h, b->buf);
        if (!e) return -1;
    }
    take(b, e >> 9);
    return (i32)(e & 511);
}

// Passes the unsent output to the sink; with keep_window then keeps only the last WINDOW bytes in the buffer.
u8 flush(State* s, bool keep_window) {
    const u32 n = s->op - s->sent;
    if (n) {
        if (n > s->max_out - s->total) return INFLATE_TOO_BIG;
        if (s->sink && !s->sink(s->user, s->out + s->sent, n)) return INFLATE_SINK_FAILED;
        s->total += n;
    }
    if (keep_window && s->op > WINDOW) {
        memmove(s->out, s->out + s->op - WINDOW, WINDOW);
        s->op = WINDOW;
    }
    s->sent = s->op;
    return INFLATE_OK;
}

u8 stored_block(State* s) {
    Bits* b = &s->b;
    take(b, b->cnt & 7);
    if (b->cnt < b->pad) return INFLATE_TRUNCATED;
    b->pos -= (b->cnt - b->pad) / 8;   // hand whole buffered bytes back to the input
    b->buf = 0;
    b->cnt = b->pad = 0;
    if (b->len - b->pos < 4) return INFLATE_TRUNCATED;
    const u8* p = b->in + b->pos;
    const u32 len = p[0] | (u32)p[1] << 8, nlen = p[2] | (u32)p[3] << 8;
    if (len != (~nlen & 0xFFFF)) return INFLATE_BAD_DATA;
    b->pos += 4;
    if (b->len - b->pos < len) return INFLATE_TRUNCATED;
    for (u32 left = len; left;) {
        if (s->op >= s->cap - OUT_SLACK) {
            const u8 st = flush(s, true);
            if (st) return st;
        }
        u32 n = s->cap - OUT_SLACK - s->op;
        if (n > left) n = left;
        memcpy(s->out + s->op, b->in + b->pos, n);
        s->op += n;
        b->pos += n;
        left -= n;
    }
    return INFLATE_OK;
}

void build_fixed(State* s) {
    u8 lens[288];
    memset(lens, 8, 144);
    memset(lens + 144, 9, 112);
    memset(lens + 256, 7, 24);
    memset(lens + 280, 8, 8);
    huff_build(&s->fixed_lit, lens, 288, false);
    memset(lens, 5, 32);
    huff_build(&s->fixed_dist, lens, 32, false);
    s->have_fixed = true;
}

u8 dynamic_header(State* s) {
    Bits* b = &s->b;
    if (!refill(b)) return INFLATE_TRUNCATED;
    const u32 hlit = 257 + take(b, 5), hdist = 1 + take(b, 5), hclen = 4 + take(b, 4);
    if (hlit > 286 || hdist > 30) return INFLATE_BAD_DATA;
    u8 clens[19] = {};
    for (u32 i = 0; i < hclen; ++i) {
        if (!refill(b)) return INFLATE_TRUNCATED;
        clens[CLEN_ORDER[i]] = (u8)take(b, 3);
    }
    Huffman* ch = &s->lit;      // the code length code is only needed until the real tables are built
    if (!huff_build(ch, clens, 19, false)) return INFLATE_BAD_DATA;

    u8 lens[286 + 30];
    const u32 total = hlit + hdist;
    for (u32 i = 0; i < total;) {
        if (!refill(b)) return INFLATE_TRUNCATED;
        const i32 sym = decode(b, ch);
        if (sym < 0) return BAD_CODE;
        if (sym < 16) {
            lens[i++] = (u8)sym;
            continue;
        }
        u32 rep;
        u8 v = 0;
        if (sym == 16) {
            if (i == 0) return INFLATE_BAD_DATA;
            v = lens[i - 1];
            rep = 3 + take(b, 2);
        } else if (sym == 17) {
            rep = 3 + take(b, 3);
        } else {
            rep = 11 + take(b, 7);
        }
        if (rep > total - i) return INFLATE_BAD_DATA;
        memset(lens + i, v, rep);
        i += rep;
    }
    if (lens[256] == 0) return INFLATE_BAD_DATA;       // no end-of-block code
    if (!huff_build(&s->lit, lens, hlit, true) || !huff_build(&s->dist, lens + hlit, hdist, true))
        return INFLATE_BAD_DATA;
    return INFLATE_OK;
}

// Decodes literal / length / distance symbols up to the end-of-block code.
u8 huffman_block(State* s, const Huffman* lit, const Huffman* dist) {
    Bits b = s->b;
    u8* out = s->out;
    u32 op = s->op;
    const u32 flush_at = s->cap - OUT_SLACK;
    u8 st = INFLATE_OK;
    for (;;) {
        if (op > flush_at) {
            if (b.cnt < b.pad) {
                st = INFLATE_TRUNCATED;
                break;
            }
            s->op = op;
            st = flush(s, true);
            if (st) break;
            op = s->op;
        }
        if (!refill(&b)) {      // 56 bits: enough for a length code + extra bits + a distance code + extra bits
            st = INFLATE_TRUNCATED;
            break;
        }
        u32 e = lit->fast[b.buf & FAST_MASK];
        if (!e && !(e = huff_slow(lit, b.buf))) {
            st = BAD_CODE;
            break;
        }
        take(&b, e >> 9);
        u32 sym = e & 511;
        if (sym < 256) {
            out[op++] = (u8)sym;
            continue;
        }
        if (sym == 256) break;
        sym -= 257;
        if (sym >= 29) {        // 286, 287
            st = INFLATE_BAD_DATA;
            break;
        }
        const u32 len = LEN_BASE[sym] + take(&b, LEN_EXTRA[sym]);
        e = dist->fast[b.buf & FAST_MASK];
        if (!e && !(e = huff_slow(dist, b.buf))) {
            st = BAD_CODE;
            break;
        }
        take(&b, e >> 9);
        sym = e & 511;
        if (sym >= 30) {        // 30, 31
            st = INFLATE_BAD_DATA;
            break;
        }
        const u32 d = DIST_BASE[sym] + take(&b, DIST_EXTRA[sym]);
        if (d > op) {           // op is the whole output so far, or at least WINDOW bytes of it
            st = INFLATE_BAD_DATA;
            break;
        }
        u8* dst = out + op;
        const u8* src = dst - d;
        op += len;
        if (d >= 8) {           // may write up to 7 bytes past the match: OUT_SLACK leaves room
            u8* end = dst + len;
            do {
                memcpy(dst, src, 8);
                dst += 8;
                src += 8;
            } while (dst < end);
        } else if (d == 1) {
            memset(dst, *src, len);
        } else {
            for (u32 i = 0; i < len; ++i) dst[i] = src[i];
        }
    }
    s->b = b;
    s->op = op;
    return st;
}

u8 inflate_blocks(State* s) {
    for (;;) {
        if (!refill(&s->b)) return INFLATE_TRUNCATED;
        const u32 last = take(&s->b, 1), type = take(&s->b, 2);
        u8 st;
        if (type == 0) {
            st = stored_block(s);
        } else if (type == 1) {
            if (!s->have_fixed) build_fixed(s);
            st = huffman_block(s, &s->fixed_lit, &s->fixed_dist);
        } else if (type == 2) {
            st = dynamic_header(s);
            if (st == INFLATE_OK) st = huffman_block(s, &s->lit, &s->dist);
        } else {
            st = INFLATE_BAD_DATA;
        }
        if (st) return st;
        if (s->b.cnt < s->b.pad) return INFLATE_TRUNCATED;
        if (last) return INFLATE_OK;
    }
}

struct CrcTables {
    u32 t[8][256];
};

constexpr CrcTables make_crc_tables() {
    CrcTables c = {};
    for (u32 i = 0; i < 256; ++i) {
        u32 r = i;
        for (int k = 0; k < 8; ++k) r = (r & 1) ? (r >> 1) ^ 0xEDB88320u : r >> 1;
        c.t[0][i] = r;
    }
    for (u32 i = 0; i < 256; ++i)
        for (int k = 1; k < 8; ++k) c.t[k][i] = (c.t[k - 1][i] >> 8) ^ c.t[0][c.t[k - 1][i] & 0xFF];
    return c;
}

constexpr CrcTables CRC = make_crc_tables();

} // namespace

const char* inflate_status_text(u8 status) {
    switch (status) {
    case INFLATE_OK: return "ok";
    case INFLATE_BAD_DATA: return "invalid deflate data";
    case INFLATE_TRUNCATED: return "deflate data is truncated";
    case INFLATE_TOO_BIG: return "deflate data decodes to more than expected";
    case INFLATE_SINK_FAILED: return "writing the decoded data failed";
    case INFLATE_NO_MEMORY: return "out of memory";
    }
    return "unknown inflate status";
}

u8 inflate_raw(const u8* in, u64 in_len, u64 max_out, InflateSink sink, void* user, u64* out_len, u64* in_used) {
    if (out_len) *out_len = 0;
    if (in_used) *in_used = 0;
    u32 cap = OUT_CAP;
    if (max_out < OUT_CAP - 2 * OUT_SLACK) cap = (u32)max_out + 2 * OUT_SLACK < OUT_MIN ? OUT_MIN : (u32)max_out + 2 * OUT_SLACK;
    State* s = (State*)malloc(sizeof(State));
    u8* out = (u8*)malloc(cap);
    if (!s || !out) {
        free(s);
        free(out);
        return INFLATE_NO_MEMORY;
    }
    memset(s, 0, sizeof(State));
    s->b.in = in;
    s->b.len = in ? in_len : 0;
    s->out = out;
    s->cap = cap;
    s->max_out = max_out;
    s->sink = sink;
    s->user = user;

    u8 st = inflate_blocks(s);
    // Invalid data that came from the zero padding past the input means the input ended early: padding bits were
    // consumed, or a code was looked up with fewer real bits left than the longest code has.
    if (st == BAD_CODE) st = s->b.cnt < s->b.pad + 15 ? INFLATE_TRUNCATED : INFLATE_BAD_DATA;
    if (st == INFLATE_BAD_DATA && s->b.cnt < s->b.pad) st = INFLATE_TRUNCATED;
    if (st == INFLATE_OK) st = flush(s, false);
    if (out_len) *out_len = s->total;
    if (in_used && st == INFLATE_OK) *in_used = (s->b.pos * 8 + s->b.pad - s->b.cnt + 7) / 8;
    free(out);
    free(s);
    return st;
}

u32 crc32_update(u32 crc, const void* p, u64 n) {
    const u8* b = (const u8*)p;
    crc = ~crc;
    for (; n >= 8; n -= 8, b += 8) {
        u32 lo, hi;
        memcpy(&lo, b, 4);
        memcpy(&hi, b + 4, 4);
        lo ^= crc;
        crc = CRC.t[7][lo & 0xFF] ^ CRC.t[6][(lo >> 8) & 0xFF] ^ CRC.t[5][(lo >> 16) & 0xFF] ^ CRC.t[4][lo >> 24] ^
              CRC.t[3][hi & 0xFF] ^ CRC.t[2][(hi >> 8) & 0xFF] ^ CRC.t[1][(hi >> 16) & 0xFF] ^ CRC.t[0][hi >> 24];
    }
    while (n--) crc = CRC.t[0][(crc ^ *b++) & 0xFF] ^ (crc >> 8);
    return ~crc;
}

}  // namespace extup_detail

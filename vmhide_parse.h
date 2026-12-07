#ifndef VMHIDE_PARSE_H
#define VMHIDE_PARSE_H

/*
 * Pure buffer parsers shared by vmhide_detect.c and test/parse_test.c.
 *
 * No Windows API here: every function takes bytes and hands names to a
 * callback, so the bounds checks can be compiled, tested and fuzzed on any
 * host. That matters because the driver under test influences two of these
 * three buffers (it edits directory information buffers, and it could edit
 * a hive it knows we are about to save), and the detector parses them while
 * running elevated. A parser that can be walked off the end of its buffer
 * turns the detector into the exploit.
 *
 * Every function must therefore survive arbitrary input: no read outside
 * [buf, buf+size), no unbounded loop, no unaligned 16-bit read.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
#include <wchar.h>
typedef wchar_t vh_wchar;        /* 16-bit on Windows, so names pass straight through */
#else
typedef uint16_t vh_wchar;
#endif

/* called once per name found; name is NOT null terminated */
typedef void (*vh_name_cb)(void *ctx, const vh_wchar *name, size_t len);
typedef void (*vh_usn_cb)(void *ctx, const vh_wchar *name, size_t len,
                          uint64_t frn, uint64_t parent_frn);

static uint16_t vh_rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static uint32_t vh_rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static uint64_t vh_rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

/* ------------------------------------------------------------------ */
/* registry hive (regf), as written by RegSaveKeyEx                    */
/* ------------------------------------------------------------------ */

#define VH_NAME_MAX 255

typedef struct { const uint8_t *bins; uint32_t size; } vh_hive;

/* data of the cell at off (past its 4-byte size field), or NULL if short */
static const uint8_t *vh_cell(const vh_hive *hv, uint32_t off, uint32_t need)
{
    if (off >= hv->size || hv->size - off < 4) return NULL;
    if (hv->size - off - 4 < need) return NULL;
    return hv->bins + off + 4;
}

/* key node: emit its name */
static void vh_hive_key(const vh_hive *hv, uint32_t off, vh_name_cb cb, void *ctx)
{
    const uint8_t *k = vh_cell(hv, off, 0x4C);
    vh_wchar name[VH_NAME_MAX];
    uint32_t len, i;

    if (!k || k[0] != 'n' || k[1] != 'k') return;
    len = vh_rd16(k + 0x48);                        /* name length in bytes */
    if (!vh_cell(hv, off, 0x4C + len)) return;      /* name runs past the cell */
    if (vh_rd16(k + 2) & 0x20) {                    /* KEY_COMP_NAME: one byte per character */
        if (len > VH_NAME_MAX) len = VH_NAME_MAX;
        for (i = 0; i < len; i++) name[i] = k[0x4C + i];
    } else {
        len /= 2;
        if (len > VH_NAME_MAX) len = VH_NAME_MAX;
        for (i = 0; i < len; i++) name[i] = vh_rd16(k + 0x4C + i * 2);
    }
    if (len) cb(ctx, name, len);
}

/* subkey list: lf/lh (offset + hash), li (offset), ri (list of lists) */
static void vh_hive_list(const vh_hive *hv, uint32_t off, vh_name_cb cb, void *ctx, int depth)
{
    const uint8_t *l = vh_cell(hv, off, 4);
    uint32_t n, i, entry;

    if (!l || depth > 8) return;                    /* depth cap: an ri cycle cannot spin */
    n = vh_rd16(l + 2);
    if (l[0] == 'l' && (l[1] == 'f' || l[1] == 'h')) entry = 8;
    else if ((l[0] == 'l' || l[0] == 'r') && l[1] == 'i') entry = 4;
    else return;
    if (!vh_cell(hv, off, 4 + n * entry)) return;   /* n <= 0xFFFF, entry <= 8: no overflow */
    for (i = 0; i < n; i++) {
        uint32_t child = vh_rd32(l + 4 + i * entry);
        if (l[0] == 'r') vh_hive_list(hv, child, cb, ctx, depth + 1);
        else vh_hive_key(hv, child, cb, ctx);
    }
}

/* names of the root key's immediate subkeys; 0 if the file is not a hive */
static int vh_hive_root_subkeys(const uint8_t *file, uint32_t size, vh_name_cb cb, void *ctx)
{
    vh_hive hv;
    const uint8_t *root;

    if (size < 0x1000 + 0x28 || memcmp(file, "regf", 4) != 0) return 0;
    hv.bins = file + 0x1000;
    hv.size = size - 0x1000;
    root = vh_cell(&hv, vh_rd32(file + 0x24), 0x4C);
    if (!root || root[0] != 'n' || root[1] != 'k') return 0;
    if (vh_rd32(root + 0x14)) vh_hive_list(&hv, vh_rd32(root + 0x1C), cb, ctx, 0);
    return 1;
}

/* ------------------------------------------------------------------ */
/* USN records, as returned by FSCTL_ENUM_USN_DATA                     */
/* ------------------------------------------------------------------ */

/*
 * Version 2 record: RecordLength(0) MajorVersion(4) FileReferenceNumber(8)
 * ParentFileReferenceNumber(16) ... FileNameLength(56) FileNameOffset(58).
 * The buffer opens with the 8-byte next-start reference number.
 * Version 3 records (128-bit file IDs) are skipped, not misread.
 */
#define VH_USN_V2_HEADER 60

static uint32_t vh_usn_walk(const uint8_t *buf, uint32_t size, vh_usn_cb cb, void *ctx)
{
    uint32_t off = 8, seen = 0;

    if (size < 8) return 0;
    while (size - off >= VH_USN_V2_HEADER) {
        const uint8_t *r = buf + off;
        uint32_t reclen = vh_rd32(r);
        uint32_t namelen = vh_rd16(r + 56), nameoff = vh_rd16(r + 58);

        if (reclen < VH_USN_V2_HEADER || reclen > size - off) break;    /* also stops reclen == 0 */
        if (vh_rd16(r + 4) == 2 && !(nameoff & 1) && !(namelen & 1) &&
            nameoff >= VH_USN_V2_HEADER && nameoff + namelen <= reclen && namelen) {
            seen++;
            cb(ctx, (const vh_wchar *)(const void *)(r + nameoff), namelen / 2,
               vh_rd64(r + 8), vh_rd64(r + 16));
        }
        off += reclen;                              /* reclen >= 60, so off always advances */
    }
    return seen;
}

/* ------------------------------------------------------------------ */
/* directory information buffers, as returned by NtQueryDirectoryFile  */
/* ------------------------------------------------------------------ */

/*
 * Every class shares the shape NextEntryOffset(0) ... FileNameLength(len_off)
 * FileName(name_off). FileDirectoryInformation is 60/64,
 * FileNamesInformation is 8/12. This is the buffer the minifilter edits, so
 * it is the one most likely to arrive malformed.
 */
static uint32_t vh_dirinfo_walk(const uint8_t *buf, uint32_t size, uint32_t len_off,
                                uint32_t name_off, vh_name_cb cb, void *ctx)
{
    uint32_t off = 0, seen = 0;

    if (name_off & 1) return 0;
    if (len_off + 4 > name_off) return 0;
    for (;;) {
        const uint8_t *e = buf + off;
        uint32_t avail, next, namelen;

        if (off >= size) break;
        avail = size - off;
        if (avail < name_off) break;
        next = vh_rd32(e);
        namelen = vh_rd32(e + len_off);
        if (namelen & 1) break;
        if (namelen > avail - name_off) break;
        if (namelen) {
            seen++;
            cb(ctx, (const vh_wchar *)(const void *)(e + name_off), namelen / 2);
        }
        if (!next) break;                           /* last entry */
        if (next < name_off || next > avail) break; /* never moves backwards or past the end */
        off += next;
    }
    return seen;
}

#endif /* VMHIDE_PARSE_H */

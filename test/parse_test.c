/*
 * parse_test.c - tests for the buffer parsers in vmhide_parse.h.
 *
 * Portable: build and run on the analysis host, no Windows needed.
 *
 *     cc -std=c99 -Wall -Wextra -fsanitize=address,undefined -g \
 *        -o parse_test test/parse_test.c && ./parse_test
 *
 * Two kinds of case:
 *   - well formed input parses to exactly the expected names
 *   - malformed input stops safely and reads nothing out of bounds
 *
 * The second kind is the point. The driver under test edits the directory
 * buffers the detector parses, and the detector runs elevated, so a parser
 * that can be walked off its buffer is worse than no detector at all. The
 * sanitizers turn any such read into a test failure.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../vmhide_parse.h"

static int g_fail, g_run;

static void check(int cond, const char *what)
{
    g_run++;
    if (!cond) {
        g_fail++;
        printf("  FAIL  %s\n", what);
    } else {
        printf("  pass  %s\n", what);
    }
}

/* ------------------------------------------------------------------ */
/* collected names                                                    */
/* ------------------------------------------------------------------ */

#define MAXNAMES 64

typedef struct { char v[MAXNAMES][256]; size_t n; } NAMES;

static void collect(void *ctx, const vh_wchar *name, size_t len)
{
    NAMES *out = (NAMES *)ctx;
    size_t i;

    if (out->n >= MAXNAMES) return;
    if (len > 255) len = 255;
    for (i = 0; i < len; i++)
        out->v[out->n][i] = name[i] < 0x80 ? (char)name[i] : '?';
    out->v[out->n][len] = 0;
    out->n++;
}

static void collect_usn(void *ctx, const vh_wchar *name, size_t len, uint64_t frn, uint64_t parent)
{
    NAMES *out = (NAMES *)ctx;

    (void)frn;
    (void)parent;
    collect(ctx, name, len);
    (void)out;
}

static int names_are(const NAMES *got, const char *const *want, size_t n)
{
    size_t i;

    if (got->n != n) return 0;
    for (i = 0; i < n; i++)
        if (strcmp(got->v[i], want[i]) != 0) return 0;
    return 1;
}

/* ------------------------------------------------------------------ */
/* buffer builder                                                     */
/* ------------------------------------------------------------------ */

typedef struct { uint8_t *b; size_t n, cap; } BUF;

static void bput(BUF *b, const void *p, size_t n)
{
    if (b->n + n > b->cap) {
        b->cap = (b->n + n) * 2 + 64;
        b->b = (uint8_t *)realloc(b->b, b->cap);
    }
    if (p) memcpy(b->b + b->n, p, n);
    else memset(b->b + b->n, 0, n);
    b->n += n;
}

static void b8(BUF *b, uint8_t v) { bput(b, &v, 1); }
static void b16(BUF *b, uint16_t v) { bput(b, &v, 2); }
static void b32(BUF *b, uint32_t v) { bput(b, &v, 4); }
static void b64(BUF *b, uint64_t v) { bput(b, &v, 8); }
static void bpad(BUF *b, size_t n) { bput(b, NULL, n); }
static void bat(BUF *b, size_t off, uint32_t v) { memcpy(b->b + off, &v, 4); }

static void butf16(BUF *b, const char *s)
{
    for (; *s; s++) b16(b, (uint8_t)*s);
}

/* ------------------------------------------------------------------ */
/* hive construction                                                  */
/* ------------------------------------------------------------------ */

/*
 * Only what the parser reads: a base block whose root cell offset is at
 * 0x24, then cells of "4-byte size, then data" indexed from file + 0x1000.
 */
typedef struct { BUF f; } HIVE;

static void hive_begin(HIVE *h)
{
    memset(h, 0, sizeof(*h));
    bput(&h->f, "regf", 4);
    bpad(&h->f, 0x1000 - 4);
}

static uint32_t hive_cell_begin(HIVE *h)
{
    uint32_t off = (uint32_t)(h->f.n - 0x1000);

    b32(&h->f, 0);                                  /* size, back-patched */
    return off;
}

static void hive_cell_end(HIVE *h, uint32_t off)
{
    size_t start = 0x1000 + off;

    bat(&h->f, start, (uint32_t)(h->f.n - start));
    while (h->f.n % 8) b8(&h->f, 0);
}

/* key node with the given name and optional subkey list */
static uint32_t hive_nk(HIVE *h, const char *name, uint32_t nsub, uint32_t sublist, int compressed)
{
    uint32_t off = hive_cell_begin(h);
    size_t namelen = strlen(name);

    bput(&h->f, "nk", 2);
    b16(&h->f, (uint16_t)(compressed ? 0x20 : 0x00));
    bpad(&h->f, 0x14 - 4);                          /* timestamp, access bits, parent offset */
    b32(&h->f, nsub);                               /* 0x14 subkey count */
    b32(&h->f, 0);                                  /* 0x18 volatile count */
    b32(&h->f, sublist);                            /* 0x1C subkey list */
    bpad(&h->f, 0x48 - 0x20);
    b16(&h->f, (uint16_t)(compressed ? namelen : namelen * 2));
    b16(&h->f, 0);                                  /* class name length */
    if (compressed) bput(&h->f, name, namelen);
    else butf16(&h->f, name);
    hive_cell_end(h, off);
    return off;
}

static uint32_t hive_list(HIVE *h, const char *sig, const uint32_t *children, uint32_t n)
{
    uint32_t off = hive_cell_begin(h), i;
    int wide = sig[1] != 'i';                       /* lf/lh carry a hash word too */

    bput(&h->f, sig, 2);
    b16(&h->f, (uint16_t)n);
    for (i = 0; i < n; i++) {
        b32(&h->f, children[i]);
        if (wide) b32(&h->f, 0);
    }
    hive_cell_end(h, off);
    return off;
}

static void hive_set_root(HIVE *h, uint32_t off) { bat(&h->f, 0x24, off); }

/* ------------------------------------------------------------------ */
/* hive tests                                                         */
/* ------------------------------------------------------------------ */

static void test_hive(void)
{
    static const char *want3[] = { "vmci", "vmhgfs", "Tcpip" };
    static const char *want2[] = { "alpha", "beta" };
    uint32_t kids[3], lists[2], root, lf;
    NAMES got;
    HIVE h;

    printf("\nhive parser\n");

    /* lf list, compressed names */
    hive_begin(&h);
    kids[0] = hive_nk(&h, "vmci", 0, 0xFFFFFFFF, 1);
    kids[1] = hive_nk(&h, "vmhgfs", 0, 0xFFFFFFFF, 1);
    kids[2] = hive_nk(&h, "Tcpip", 0, 0xFFFFFFFF, 1);
    lf = hive_list(&h, "lf", kids, 3);
    root = hive_nk(&h, "Services", 3, lf, 1);
    hive_set_root(&h, root);
    memset(&got, 0, sizeof(got));
    check(vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got) == 1, "lf hive is recognised");
    check(names_are(&got, want3, 3), "lf hive yields all three subkey names");
    free(h.f.b);

    /* lh list, UTF-16 names */
    hive_begin(&h);
    kids[0] = hive_nk(&h, "alpha", 0, 0xFFFFFFFF, 0);
    kids[1] = hive_nk(&h, "beta", 0, 0xFFFFFFFF, 0);
    lf = hive_list(&h, "lh", kids, 2);
    root = hive_nk(&h, "root", 2, lf, 1);
    hive_set_root(&h, root);
    memset(&got, 0, sizeof(got));
    vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got);
    check(names_are(&got, want2, 2), "lh hive yields UTF-16 subkey names");
    free(h.f.b);

    /* ri list pointing at two li lists */
    hive_begin(&h);
    kids[0] = hive_nk(&h, "vmci", 0, 0xFFFFFFFF, 1);
    lists[0] = hive_list(&h, "li", &kids[0], 1);
    kids[1] = hive_nk(&h, "vmhgfs", 0, 0xFFFFFFFF, 1);
    lists[1] = hive_list(&h, "li", &kids[1], 1);
    lf = hive_list(&h, "ri", lists, 2);
    root = hive_nk(&h, "root", 2, lf, 1);
    hive_set_root(&h, root);
    memset(&got, 0, sizeof(got));
    vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got);
    check(got.n == 2 && strcmp(got.v[0], "vmci") == 0 && strcmp(got.v[1], "vmhgfs") == 0,
          "ri hive descends into both li lists");
    free(h.f.b);

    /* an ri list that points at itself must not recurse forever */
    hive_begin(&h);
    {
        uint32_t self = hive_cell_begin(&h);

        bput(&h.f, "ri", 2);
        b16(&h.f, 1);
        b32(&h.f, self);
        hive_cell_end(&h, self);
        root = hive_nk(&h, "root", 1, self, 1);
        hive_set_root(&h, root);
    }
    memset(&got, 0, sizeof(got));
    vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got);
    check(got.n == 0, "self-referencing ri list terminates and yields nothing");
    free(h.f.b);

    /* a name length that runs past the end of the cell must be rejected */
    hive_begin(&h);
    kids[0] = hive_nk(&h, "vmci", 0, 0xFFFFFFFF, 1);
    bat(&h.f, 0x1000 + kids[0] + 4 + 0x48, 0x0000FFFF);     /* name length 65535 */
    lf = hive_list(&h, "lf", kids, 1);
    root = hive_nk(&h, "root", 1, lf, 1);
    hive_set_root(&h, root);
    memset(&got, 0, sizeof(got));
    vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got);
    check(got.n == 0, "over-long key name is skipped, not read");
    free(h.f.b);

    /* subkey list offset past the end of the file */
    hive_begin(&h);
    root = hive_nk(&h, "root", 1, 0x7FFFFFFF, 1);
    hive_set_root(&h, root);
    memset(&got, 0, sizeof(got));
    check(vh_hive_root_subkeys(h.f.b, (uint32_t)h.f.n, collect, &got) == 1 && got.n == 0,
          "out-of-range subkey list offset yields nothing");
    free(h.f.b);

    /* not a hive, and a truncated hive */
    memset(&got, 0, sizeof(got));
    check(vh_hive_root_subkeys((const uint8_t *)"MZ\x90\x00", 4, collect, &got) == 0,
          "a non-hive file is rejected");
    hive_begin(&h);
    kids[0] = hive_nk(&h, "vmci", 0, 0xFFFFFFFF, 1);
    lf = hive_list(&h, "lf", kids, 1);
    root = hive_nk(&h, "root", 1, lf, 1);
    hive_set_root(&h, root);
    check(vh_hive_root_subkeys(h.f.b, 0x1010, collect, &got) == 0, "a truncated hive is rejected");
    free(h.f.b);
}

/* ------------------------------------------------------------------ */
/* USN tests                                                          */
/* ------------------------------------------------------------------ */

static size_t usn_record(BUF *b, const char *name, uint64_t frn, uint64_t parent, uint16_t major)
{
    size_t start = b->n;
    size_t namelen = strlen(name) * 2;

    b32(b, 0);                                      /* RecordLength, back-patched */
    b16(b, major);
    b16(b, 0);
    b64(b, frn);
    b64(b, parent);
    bpad(b, 56 - 24);
    b16(b, (uint16_t)namelen);
    b16(b, VH_USN_V2_HEADER);
    butf16(b, name);
    while ((b->n - start) % 8) b8(b, 0);
    bat(b, start, (uint32_t)(b->n - start));
    return start;
}

static void test_usn(void)
{
    static const char *want[] = { "vmci.sys", "ntfs.sys" };
    NAMES got;
    BUF b;
    size_t r1, r2;

    printf("\nUSN parser\n");

    memset(&b, 0, sizeof(b));
    b64(&b, 0);
    r1 = usn_record(&b, "vmci.sys", 100, 5, 2);
    r2 = usn_record(&b, "ntfs.sys", 101, 5, 2);
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk(b.b, (uint32_t)b.n, collect_usn, &got) == 2 && names_are(&got, want, 2),
          "two well formed records yield both names");

    /* a zero RecordLength must stop the walk, not spin */
    bat(&b, r2, 0);
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk(b.b, (uint32_t)b.n, collect_usn, &got) == 1,
          "zero RecordLength stops the walk after the first record");

    /* a RecordLength past the end of the buffer must stop the walk */
    bat(&b, r2, 0x7FFFFFFF);
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk(b.b, (uint32_t)b.n, collect_usn, &got) == 1,
          "over-long RecordLength stops the walk");

    /* a name that runs past its own record must be skipped */
    bat(&b, r2, 96);
    b.b[r2 + 56] = 0xF0;                            /* FileNameLength 0xF0 */
    b.b[r2 + 57] = 0x00;
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk(b.b, (uint32_t)b.n, collect_usn, &got) == 1,
          "name running past the record is skipped");

    /* version 3 records are skipped rather than misread */
    free(b.b);
    memset(&b, 0, sizeof(b));
    b64(&b, 0);
    usn_record(&b, "vmci.sys", 100, 5, 3);
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk(b.b, (uint32_t)b.n, collect_usn, &got) == 0, "version 3 records are skipped");
    free(b.b);

    /* a buffer shorter than one header */
    memset(&got, 0, sizeof(got));
    check(vh_usn_walk((const uint8_t *)"\0\0\0\0\0\0\0\0", 8, collect_usn, &got) == 0,
          "an empty buffer yields nothing");
    (void)r1;
}

/* ------------------------------------------------------------------ */
/* directory information tests                                        */
/* ------------------------------------------------------------------ */

#define DIRINFO_LEN_OFF 60
#define DIRINFO_NAME_OFF 64

static size_t dirinfo_entry(BUF *b, const char *name, int last)
{
    size_t start = b->n;
    size_t namelen = strlen(name) * 2;

    b32(b, 0);                                      /* NextEntryOffset, back-patched */
    bpad(b, DIRINFO_LEN_OFF - 4);
    b32(b, (uint32_t)namelen);
    butf16(b, name);
    while ((b->n - start) % 8) b8(b, 0);
    if (!last) bat(b, start, (uint32_t)(b->n - start));
    return start;
}

static void test_dirinfo(void)
{
    static const char *want[] = { ".", "vmci.sys", "ntfs.sys" };
    NAMES got;
    BUF b;
    size_t e2, e3;

    printf("\ndirectory information parser\n");

    memset(&b, 0, sizeof(b));
    dirinfo_entry(&b, ".", 0);
    e2 = dirinfo_entry(&b, "vmci.sys", 0);
    e3 = dirinfo_entry(&b, "ntfs.sys", 1);
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 3 &&
          names_are(&got, want, 3), "three entries, last with NextEntryOffset 0, all parse");

    /* NextEntryOffset pointing backwards must stop the walk */
    bat(&b, e2, 4);
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 2,
          "NextEntryOffset smaller than the header stops the walk");

    /* NextEntryOffset past the end must stop the walk */
    bat(&b, e2, 0x7FFFFFFF);
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 2,
          "NextEntryOffset past the buffer stops the walk");

    /* a FileNameLength past the end of the buffer must stop the walk */
    bat(&b, e2, 96);
    bat(&b, e3 + DIRINFO_LEN_OFF, 0x0FFFFFFF);
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 2,
          "FileNameLength past the buffer stops the walk");
    free(b.b);

    /* a single truncated entry */
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk((const uint8_t *)"\0\0\0\0", 4, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 0,
          "a buffer shorter than one header yields nothing");

    /* a single-entry buffer: what is left when a filter removes all but one */
    memset(&b, 0, sizeof(b));
    dirinfo_entry(&b, "only.sys", 1);
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 1 &&
          strcmp(got.v[0], "only.sys") == 0, "a single entry with NextEntryOffset 0 parses");
    free(b.b);

    /* an emptied buffer: the filter removed the only entry there was */
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk((const uint8_t *)"", 0, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 0,
          "a zero-length buffer yields nothing and does not loop");

    /* an entry left in place with its name removed */
    memset(&b, 0, sizeof(b));
    dirinfo_entry(&b, "gone.sys", 0);
    dirinfo_entry(&b, "kept.sys", 1);
    bat(&b, DIRINFO_LEN_OFF, 0);                    /* first entry, FileNameLength 0 */
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got) == 1 &&
          strcmp(got.v[0], "kept.sys") == 0, "a zero-length name is skipped and the chain continues");
    free(b.b);

    /* FileNamesInformation shape */
    memset(&b, 0, sizeof(b));
    {
        size_t start = b.n;
        b32(&b, 0);
        b32(&b, 0);
        b32(&b, 16);                                /* FileNameLength */
        butf16(&b, "vmhgfs.sys");
        bat(&b, start, 0);
    }
    memset(&got, 0, sizeof(got));
    check(vh_dirinfo_walk(b.b, (uint32_t)b.n, 8, 12, collect, &got) == 1 &&
          strcmp(got.v[0], "vmhgfs.s") == 0, "FileNamesInformation offsets parse");
    free(b.b);
}

/* ------------------------------------------------------------------ */
/* mutation fuzz                                                      */
/* ------------------------------------------------------------------ */

static uint32_t rnd_state = 12345;

static uint32_t rnd(void)
{
    rnd_state = rnd_state * 1103515245u + 12345u;
    return rnd_state >> 8;
}

/*
 * Take a well formed buffer of each kind, flip bytes at random and parse
 * it. Nothing is asserted about the output: the sanitizers are the oracle,
 * and any read outside the buffer aborts the run.
 */
static void test_fuzz(void)
{
    const int rounds = 30000;
    uint8_t *scratch;
    NAMES got;
    HIVE h;
    BUF usn, dir;
    uint32_t kids[2], lf, root;
    int i, j;

    printf("\nmutation fuzz (sanitizers are the oracle)\n");

    hive_begin(&h);
    kids[0] = hive_nk(&h, "vmci", 0, 0xFFFFFFFF, 1);
    kids[1] = hive_nk(&h, "vmhgfs", 0, 0xFFFFFFFF, 0);
    lf = hive_list(&h, "lf", kids, 2);
    root = hive_nk(&h, "Services", 2, lf, 1);
    hive_set_root(&h, root);

    memset(&usn, 0, sizeof(usn));
    b64(&usn, 0);
    usn_record(&usn, "vmci.sys", 100, 5, 2);
    usn_record(&usn, "ntfs.sys", 101, 5, 2);

    memset(&dir, 0, sizeof(dir));
    dirinfo_entry(&dir, "vmci.sys", 0);
    dirinfo_entry(&dir, "ntfs.sys", 1);

    scratch = (uint8_t *)malloc(h.f.n > usn.n ? (h.f.n > dir.n ? h.f.n : dir.n)
                                              : (usn.n > dir.n ? usn.n : dir.n));
    for (i = 0; i < rounds; i++) {
        const struct { const uint8_t *b; size_t n; int kind; } srcs[] = {
            { h.f.b, h.f.n, 0 }, { usn.b, usn.n, 1 }, { dir.b, dir.n, 2 },
        };
        int k = i % 3;
        size_t n = srcs[k].n;
        size_t trunc = (rnd() % 8) ? n : rnd() % (n + 1);    /* sometimes truncate too */

        memcpy(scratch, srcs[k].b, n);
        for (j = 0; j < 1 + (int)(rnd() % 6); j++)
            scratch[rnd() % n] = (uint8_t)rnd();
        memset(&got, 0, sizeof(got));
        if (k == 0) vh_hive_root_subkeys(scratch, (uint32_t)trunc, collect, &got);
        else if (k == 1) vh_usn_walk(scratch, (uint32_t)trunc, collect_usn, &got);
        else vh_dirinfo_walk(scratch, (uint32_t)trunc, DIRINFO_LEN_OFF, DIRINFO_NAME_OFF, collect, &got);
    }
    check(1, "30000 mutated buffers parsed without an out-of-bounds read or a hang");

    free(scratch);
    free(h.f.b);
    free(usn.b);
    free(dir.b);
}

int main(void)
{
    printf("vmhide_parse.h tests\n");
    test_hive();
    test_usn();
    test_dirinfo();
    test_fuzz();
    printf("\n%d of %d checks passed\n", g_run - g_fail, g_run);
    return g_fail ? 1 : 0;
}

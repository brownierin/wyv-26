/*
 * vmhide_detect.c
 *
 * Test case: detect a kernel-mode driver that hides VMware guest artifacts
 * from user mode using a registry filter (CmRegisterCallbackEx) and a file
 * system minifilter (FltRegisterFilter).
 *
 * What the driver does, and the gap each check uses:
 *
 *   Registry filter
 *     - fails open/create of hide-list keys with "not found"
 *         -> loaded kernel modules whose service key "does not exist"
 *         -> --probe: a create that returns "not found" under an existing parent
 *     - squashes hidden subkeys/values out of enumeration results
 *         -> the counts the key itself reports (NtQueryKey is not handled)
 *         -> an offline parse of a hive written by RegSaveKeyEx
 *     - hides or rewrites identity values (BIOS strings, disk identifiers)
 *         -> raw SMBIOS and disk inquiry data, read without the registry
 *
 *   Minifilter
 *     - edits FileBoth-/FileIdBoth-/FileFullDirectoryInformation results
 *         -> the same directory listed with a class it does not edit
 *         -> the NTFS MFT (FSCTL_ENUM_USN_DATA)
 *     - fails IRP_MJ_CREATE on hide-list paths with "not found"
 *         -> open by file ID, loaded modules whose image "does not exist"
 *         -> --probe: a mkdir that returns "not found" under an existing parent
 *     - registers at an FSFilter Anti-Virus altitude (320000-329999)
 *         -> FltMgr's filter list, flagged when not on the baseline
 *
 * The hide lists are the tables k_hide_keys, k_hide_paths, k_mft_names and
 * k_vm_modules. The checks do not depend on them being complete: the count,
 * hive, information-class and MFT comparisons report whatever is hidden.
 *
 * Run elevated, x64, inside the guest under test.
 *
 * Exit code: 0 = no findings, 1 = weak findings only, 2 = strong finding
 *            (hiding driver detected), 3 = could not run.
 *
 * Build (MSVC, x64 developer prompt):
 *     cl /nologo /W4 /O2 vmhide_detect.c
 * Options:
 *     --deep   also save and compare the whole HKLM\SOFTWARE hive (slow,
 *              needs a few hundred MB of temp space)
 *     --probe  run the create probes. On a clean guest without VMware Tools
 *              this creates and immediately removes one volatile registry
 *              key and one empty directory; otherwise it writes nothing.
 */

#define _CRT_SECURE_NO_WARNINGS
#define PSAPI_VERSION 2
#include <windows.h>
#include <winioctl.h>
#include <psapi.h>
#include <fltuser.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <wctype.h>

#ifdef _MSC_VER
#include <intrin.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "fltlib.lib")
#endif

#include "vmhide_parse.h"   /* buffer parsers, tested by test/parse_test.c */

#ifndef _WIN64
#error Build as x64: a 32-bit build is subject to WOW64 registry and file redirection.
#endif

#define COUNTOF(a) (sizeof(a) / sizeof((a)[0]))

/* ------------------------------------------------------------------ */
/* reporting                                                          */
/* ------------------------------------------------------------------ */

enum { OK, INFO, WEAK, STRONG };

static int g_weak, g_strong;

static void emit(int sev, const wchar_t *fmt, ...)
{
    static const wchar_t *tag[] = { L"  ok  ", L" info ", L" WEAK ", L"STRONG" };
    va_list ap;

    if (sev == WEAK) g_weak++;
    if (sev == STRONG) g_strong++;
    wprintf(L"[%ls] ", tag[sev]);
    va_start(ap, fmt);
    vwprintf(fmt, ap);
    va_end(ap);
    wprintf(L"\n");
}

static void section(const wchar_t *title)
{
    wprintf(L"\n== %ls ==\n", title);
}

/* ------------------------------------------------------------------ */
/* small helpers                                                      */
/* ------------------------------------------------------------------ */

static int has_vmware_w(const wchar_t *s)
{
    for (; *s; s++)
        if (_wcsnicmp(s, L"vmware", 6) == 0) return 1;
    return 0;
}

static int has_vmware_a(const char *s)
{
    for (; *s; s++)
        if (_strnicmp(s, "vmware", 6) == 0) return 1;
    return 0;
}

static int not_found(DWORD err)
{
    return err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND;
}

/* 1 if the path lookup says "does not exist" (other errors count as visible) */
static int path_hidden(const wchar_t *path)
{
    return GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES && not_found(GetLastError());
}

/* 1 if opening the HKLM key says "does not exist" */
static int key_hidden(const wchar_t *path)
{
    HKEY h;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_QUERY_VALUE, &h);

    if (rc == ERROR_SUCCESS) RegCloseKey(h);
    return not_found((DWORD)rc);
}

static LONG reg_string(const wchar_t *path, const wchar_t *value, wchar_t *out, DWORD cch)
{
    DWORD cb = cch * sizeof(wchar_t);

    out[0] = 0;
    return RegGetValueW(HKEY_LOCAL_MACHINE, path, value,
                        RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, NULL, out, &cb);
}

/* Turn a kernel-style image path into a Win32 path. Returns 0 if unknown form. */
static int to_win32_path(const wchar_t *in, wchar_t *out, size_t cch)
{
    wchar_t windir[MAX_PATH], expanded[MAX_PATH * 2];
    int n;

    if (!GetSystemWindowsDirectoryW(windir, MAX_PATH)) return 0;
    if (!ExpandEnvironmentStringsW(in, expanded, (DWORD)COUNTOF(expanded))) return 0;
    in = expanded;

    if (_wcsnicmp(in, L"\\SystemRoot\\", 12) == 0)
        n = _snwprintf(out, cch, L"%ls\\%ls", windir, in + 12);
    else if (wcsncmp(in, L"\\??\\", 4) == 0)
        n = _snwprintf(out, cch, L"%ls", in + 4);
    else if (in[0] == L'\\' && in[1] != L'\\')
        n = _snwprintf(out, cch, L"%lc:%ls", windir[0], in);      /* \Windows\... */
    else if (in[0] && in[1] == L':')
        n = _snwprintf(out, cch, L"%ls", in);
    else if (in[0] && in[0] != L'\\')
        n = _snwprintf(out, cch, L"%ls\\%ls", windir, in);        /* system32\drivers\x.sys */
    else
        return 0;
    return n > 0 && (size_t)n < cch;
}

/* case-insensitive set of names */
typedef struct { wchar_t **v; DWORDLONG *ids; size_t n, cap; } NAMESET;

static void ns_add(NAMESET *s, const wchar_t *name, size_t len, DWORDLONG id)
{
    wchar_t *copy;

    if (s->n == s->cap) {
        size_t cap = s->cap ? s->cap * 2 : 256;
        wchar_t **v = (wchar_t **)realloc(s->v, cap * sizeof(*v));
        DWORDLONG *ids;
        if (!v) return;
        s->v = v;
        ids = (DWORDLONG *)realloc(s->ids, cap * sizeof(*ids));
        if (!ids) return;
        s->ids = ids;
        s->cap = cap;
    }
    copy = (wchar_t *)malloc((len + 1) * sizeof(wchar_t));
    if (!copy) return;
    memcpy(copy, name, len * sizeof(wchar_t));
    copy[len] = 0;
    s->ids[s->n] = id;
    s->v[s->n++] = copy;
}

static int ns_has(const NAMESET *s, const wchar_t *name)
{
    size_t i;

    for (i = 0; i < s->n; i++)
        if (_wcsicmp(s->v[i], name) == 0) return 1;
    return 0;
}

static void ns_free(NAMESET *s)
{
    size_t i;

    for (i = 0; i < s->n; i++) free(s->v[i]);
    free(s->v);
    free(s->ids);
    memset(s, 0, sizeof(*s));
}

static int enable_privilege(const wchar_t *name)
{
    HANDLE tok;
    TOKEN_PRIVILEGES tp;
    int ok;

    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &tok)) return 0;
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    ok = LookupPrivilegeValueW(NULL, name, &tp.Privileges[0].Luid) &&
         AdjustTokenPrivileges(tok, FALSE, &tp, 0, NULL, NULL) &&
         GetLastError() == ERROR_SUCCESS;
    CloseHandle(tok);
    return ok;
}

static int is_elevated(void)
{
    HANDLE tok;
    TOKEN_ELEVATION te;
    DWORD cb;
    int elevated = 0;

    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &te, sizeof(te), &cb))
            elevated = te.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return elevated;
}

/* ------------------------------------------------------------------ */
/* 1. ground truth                                                    */
/* ------------------------------------------------------------------ */

#define T_CPUID  1
#define T_SMBIOS 2
#define T_DISK   4
#define T_MODULE 8

static int g_guest;                 /* T_* bits: hardware-level VMware signals */
static char g_smbios_vendor[128];   /* SMBIOS type 1 manufacturer */
static char g_smbios_product[128];  /* SMBIOS type 1 product name */

static void cpuid_leaf(unsigned leaf, int r[4])
{
#ifdef _MSC_VER
    __cpuid(r, (int)leaf);
#else
    __asm__("cpuid" : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3]) : "a"(leaf), "c"(0));
#endif
}

static void check_cpuid(void)
{
    int r[4];
    char vendor[13] = { 0 };

    cpuid_leaf(1, r);
    if (!(((unsigned)r[2] >> 31) & 1)) {
        emit(INFO, L"CPUID: hypervisor-present bit is clear");
        return;
    }
    cpuid_leaf(0x40000000, r);
    memcpy(vendor, &r[1], 4);
    memcpy(vendor + 4, &r[2], 4);
    memcpy(vendor + 8, &r[3], 4);
    if (memcmp(vendor, "VMwareVMware", 12) == 0) {
        g_guest |= T_CPUID;
        emit(INFO, L"CPUID: hypervisor vendor is VMwareVMware");
    } else {
        emit(INFO, L"CPUID: hypervisor present, vendor \"%hs\"", vendor);
    }
}

static void smbios_string(const BYTE *strs, const BYTE *end, BYTE idx, char *out, size_t cch)
{
    out[0] = 0;
    if (!idx) return;
    while (strs < end && *strs) {
        size_t len = strnlen((const char *)strs, (size_t)(end - strs));
        if (--idx == 0) {
            if (len >= cch) len = cch - 1;
            memcpy(out, strs, len);
            out[len] = 0;
            return;
        }
        strs += len + 1;
    }
}

static void check_smbios(void)
{
    const DWORD RSMB = 0x52534D42;  /* 'RSMB' */
    UINT cb = GetSystemFirmwareTable(RSMB, 0, NULL, 0);
    BYTE *buf;
    const BYTE *p, *end;
    DWORD len;

    if (cb < 8 || !(buf = (BYTE *)malloc(cb))) {
        emit(INFO, L"SMBIOS: raw table not available (error %lu)", GetLastError());
        return;
    }
    if (GetSystemFirmwareTable(RSMB, 0, buf, cb) != cb) {
        emit(INFO, L"SMBIOS: raw table read failed (error %lu)", GetLastError());
        free(buf);
        return;
    }
    /* RawSMBIOSData: 4 bytes of version info, DWORD Length, then the table */
    memcpy(&len, buf + 4, 4);
    if (len > cb - 8) len = cb - 8;
    p = buf + 8;
    end = p + len;
    while (p + 4 <= end && p[1] >= 4 && p + p[1] <= end) {
        const BYTE *strs = p + p[1];

        if (p[0] == 1 && p[1] >= 6) {   /* System Information */
            smbios_string(strs, end, p[4], g_smbios_vendor, sizeof(g_smbios_vendor));
            smbios_string(strs, end, p[5], g_smbios_product, sizeof(g_smbios_product));
        }
        if (p[0] == 127) break;         /* end of table */
        while (strs + 1 < end && (strs[0] || strs[1])) strs++;
        p = strs + 2;
    }
    free(buf);

    emit(INFO, L"SMBIOS (raw): manufacturer \"%hs\", product \"%hs\"", g_smbios_vendor, g_smbios_product);
    if (has_vmware_a(g_smbios_vendor) || has_vmware_a(g_smbios_product)) g_guest |= T_SMBIOS;
}

static void check_disk(void)
{
    HANDLE h = CreateFileW(L"\\\\.\\PhysicalDrive0", 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    STORAGE_PROPERTY_QUERY q;
    BYTE buf[1024];
    DWORD n = 0;
    const STORAGE_DEVICE_DESCRIPTOR *d = (const STORAGE_DEVICE_DESCRIPTOR *)buf;
    const char *vendor = "", *product = "";

    if (h == INVALID_HANDLE_VALUE) {
        emit(INFO, L"Disk: cannot open PhysicalDrive0 (error %lu)", GetLastError());
        return;
    }
    memset(&q, 0, sizeof(q));
    memset(buf, 0, sizeof(buf));
    q.PropertyId = StorageDeviceProperty;
    q.QueryType = PropertyStandardQuery;
    if (!DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q), buf, sizeof(buf) - 1, &n, NULL) ||
        n < sizeof(*d)) {
        emit(INFO, L"Disk: IOCTL_STORAGE_QUERY_PROPERTY failed (error %lu)", GetLastError());
        CloseHandle(h);
        return;
    }
    CloseHandle(h);
    if (d->VendorIdOffset && d->VendorIdOffset < n) vendor = (const char *)buf + d->VendorIdOffset;
    if (d->ProductIdOffset && d->ProductIdOffset < n) product = (const char *)buf + d->ProductIdOffset;
    emit(INFO, L"Disk (inquiry data): vendor \"%hs\", product \"%hs\"", vendor, product);
    if (has_vmware_a(vendor) || has_vmware_a(product)) g_guest |= T_DISK;
}

/* VMware guest kernel modules and the service key each one is loaded from */
static const struct { const wchar_t *file, *service; } k_vm_modules[] = {
    { L"vmci.sys",       L"vmci" },         /* service key and file both on the hide list */
    { L"vmhgfs.sys",     L"vmhgfs" },
    { L"vmmouse.sys",    L"vmmouse" },
    { L"vmusbmouse.sys", L"vmusbmouse" },
    { L"vmmemctl.sys",   L"VMMEMCTL" },
    { L"vmrawdsk.sys",   L"vmrawdsk" },
    { L"vmx_svga.sys",   L"vmx_svga" },
    { L"vmxnet.sys",     L"vmxnet" },
    { L"vmscsi.sys",     L"vmscsi" },
    { L"vm3dmp.sys",     L"vm3dmp" },       /* file on the hide list, service key is not */
    { L"vsock.sys",      L"vsock" },
    { L"pvscsi.sys",     L"pvscsi" },       /* not hidden: guest evidence only */
};

/*
 * The loaded-module list comes from the kernel loader, not from the registry
 * or the file system, so a module that is loaded but whose service key or
 * image file "does not exist" is a direct contradiction.
 */
static void check_modules(void)
{
    static LPVOID bases[4096];
    DWORD cb = 0, n, i;
    size_t j;

    if (!EnumDeviceDrivers(bases, sizeof(bases), &cb)) {
        emit(INFO, L"Modules: EnumDeviceDrivers failed (error %lu)", GetLastError());
        return;
    }
    n = (DWORD)((cb < sizeof(bases) ? cb : sizeof(bases)) / sizeof(bases[0]));
    for (i = 0; i < n; i++) {
        wchar_t nt[MAX_PATH], base[MAX_PATH], w32[MAX_PATH * 2], key[300];
        const wchar_t *service = NULL;

        if (!bases[i]) continue;
        if (!GetDeviceDriverBaseNameW(bases[i], base, MAX_PATH)) continue;
        if (!GetDeviceDriverFileNameW(bases[i], nt, MAX_PATH)) continue;

        for (j = 0; j < COUNTOF(k_vm_modules); j++)
            if (_wcsicmp(base, k_vm_modules[j].file) == 0) service = k_vm_modules[j].service;

        if (service) {
            g_guest |= T_MODULE;
            emit(INFO, L"Modules: VMware guest driver %ls is loaded", base);
            _snwprintf(key, COUNTOF(key), L"SYSTEM\\CurrentControlSet\\Services\\%ls", service);
            key[COUNTOF(key) - 1] = 0;
            if (key_hidden(key))
                emit(STRONG, L"%ls is loaded but its service key HKLM\\%ls is not visible", base, key);
        }

        if (_wcsnicmp(base, L"dump_", 5) == 0) continue;    /* crash dump stack, no file by design */
        if (!to_win32_path(nt, w32, COUNTOF(w32))) continue;
        if (path_hidden(w32))
            emit(service ? STRONG : WEAK, L"%ls is loaded but its image file is not visible: %ls", base, w32);
    }
}

static void check_code_integrity(void)
{
    typedef LONG (WINAPI *NTQSI)(ULONG, PVOID, ULONG, PULONG);
    struct { ULONG Length; ULONG Options; } ci = { sizeof(ci), 0 };
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NTQSI query = ntdll ? (NTQSI)(void *)GetProcAddress(ntdll, "NtQuerySystemInformation") : NULL;

    if (!query || query(103 /* SystemCodeIntegrityInformation */, &ci, sizeof(ci), NULL) < 0) {
        emit(INFO, L"Code integrity: query failed");
        return;
    }
    if (!(ci.Options & 0x01))
        emit(WEAK, L"Code integrity is disabled (options 0x%lx): unsigned drivers can load", ci.Options);
    else if (ci.Options & 0x02)
        emit(WEAK, L"Test signing is on (options 0x%lx): test-signed drivers can load", ci.Options);
    else
        emit(OK, L"Code integrity enforced, test signing off (options 0x%lx)", ci.Options);
}

/* ------------------------------------------------------------------ */
/* 2. identity values: registry copies vs. their hardware source      */
/* ------------------------------------------------------------------ */

static void check_value_count(const wchar_t *path);

/* registry keys the driver hides (prefix match on the full key path) */
static const wchar_t *k_hide_keys[] = {
    L"SOFTWARE\\VMware, Inc.",
    L"SOFTWARE\\WOW6432Node\\VMware, Inc.",
    L"SYSTEM\\CurrentControlSet\\Services\\vmci",
    L"SYSTEM\\CurrentControlSet\\Services\\vmhgfs",
    L"SYSTEM\\CurrentControlSet\\Services\\VMMEMCTL",
    L"SYSTEM\\CurrentControlSet\\Services\\vmmouse",
    L"SYSTEM\\CurrentControlSet\\Services\\vmrawdsk",
    L"SYSTEM\\CurrentControlSet\\Services\\vmusbmouse",
    L"SYSTEM\\CurrentControlSet\\Services\\vmvss",
    L"SYSTEM\\CurrentControlSet\\Services\\vmscsi",
    L"SYSTEM\\CurrentControlSet\\Services\\vmx_svga",
    L"SYSTEM\\CurrentControlSet\\Services\\vmxnet",
    L"SYSTEM\\CurrentControlSet\\Services\\vmx86",
    L"SYSTEM\\CurrentControlSet\\Services\\VMTools",
    L"SYSTEM\\CurrentControlSet\\Services\\vmware",
};

/* files and directory trees the driver hides (environment strings are expanded) */
static const wchar_t *k_hide_paths[] = {
    L"%SystemRoot%\\System32\\drivers\\vmmouse.sys",
    L"%SystemRoot%\\System32\\drivers\\vmhgfs.sys",
    L"%SystemRoot%\\System32\\drivers\\vmnet.sys",
    L"%SystemRoot%\\System32\\drivers\\vmusbmouse.sys",
    L"%SystemRoot%\\System32\\drivers\\vmx_svga.sys",
    L"%SystemRoot%\\System32\\drivers\\vmxnet.sys",
    L"%SystemRoot%\\System32\\drivers\\vm3dmp.sys",
    L"%SystemRoot%\\System32\\drivers\\vmci.sys",
    L"%SystemRoot%\\System32\\drivers\\vmmemctl.sys",
    L"%SystemRoot%\\System32\\drivers\\vmrawdsk.sys",
    L"%SystemRoot%\\System32\\drivers\\vmusb.sys",
    L"%SystemRoot%\\System32\\drivers\\vsock.sys",
    L"%SystemRoot%\\System32\\vmGuestLib.dll",
    L"%SystemRoot%\\System32\\vmGuestLibJava.dll",
    L"%ProgramFiles%\\VMware",
    L"%CommonProgramFiles%\\VMware",
};

/* base names searched for across the whole MFT (hidden files plus files inside the hidden trees) */
static const wchar_t *k_mft_names[] = {
    L"vmmouse.sys", L"vmhgfs.sys", L"vmnet.sys", L"vmusbmouse.sys", L"vmx_svga.sys", L"vmxnet.sys",
    L"vm3dmp.sys", L"vmci.sys", L"vmmemctl.sys", L"vmrawdsk.sys", L"vmusb.sys", L"vsock.sys",
    L"vmGuestLib.dll", L"vmGuestLibJava.dll",
    L"vmtoolsd.exe", L"vm3dservice.exe", L"VGAuthService.exe", L"vmacthlp.exe",
};

static void trim_w(wchar_t *s)
{
    size_t n = wcslen(s);

    while (n && (s[n - 1] == L' ' || s[n - 1] == L'\t')) s[--n] = 0;
}

/*
 * These registry strings are copied from SMBIOS at boot. A value that is
 * gone was hidden; a value that differs was rewritten (the driver can swap
 * in a benign OEM string such as "Dell Inc." instead of hiding).
 */
static void compare_with_smbios(const wchar_t *key, const wchar_t *value, const char *raw, int sev)
{
    wchar_t reg[512], want[128];
    size_t i;
    LONG rc;

    if (!raw[0]) return;
    for (i = 0; raw[i] && i < COUNTOF(want) - 1; i++) want[i] = (unsigned char)raw[i];
    want[i] = 0;
    trim_w(want);
    rc = reg_string(key, value, reg, COUNTOF(reg));
    trim_w(reg);
    if (rc == ERROR_FILE_NOT_FOUND)
        emit(sev, L"HKLM\\%ls \"%ls\" is missing, raw SMBIOS has \"%ls\" (value hidden)", key, value, want);
    else if (rc != ERROR_SUCCESS)
        emit(INFO, L"HKLM\\%ls \"%ls\": cannot read (error %ld)", key, value, rc);
    else if (_wcsicmp(reg, want) != 0)
        emit(sev, L"HKLM\\%ls \"%ls\" is \"%ls\", raw SMBIOS has \"%ls\" (value rewritten)", key, value, reg, want);
    else
        emit(OK, L"HKLM\\%ls \"%ls\" matches raw SMBIOS", key, value);
}

typedef struct { int units, ids, vmware_ids; } SCSISTAT;

/* HARDWARE\DEVICEMAP\Scsi \ Scsi Port N \ Scsi Bus N \ Target Id N \ Logical Unit Id N */
static void walk_scsi(const wchar_t *path, int depth, SCSISTAT *st)
{
    wchar_t name[256], child[512], id[256];
    DWORD idx, len;
    HKEY h;

    if (depth == 4) {
        st->units++;
        check_value_count(path);
        if (reg_string(path, L"Identifier", id, COUNTOF(id)) == ERROR_SUCCESS) {
            st->ids++;
            if (has_vmware_w(id)) st->vmware_ids++;
        }
        return;
    }
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    for (idx = 0, len = COUNTOF(name);
         RegEnumKeyExW(h, idx, name, &len, NULL, NULL, NULL, NULL) == ERROR_SUCCESS;
         idx++, len = COUNTOF(name)) {
        _snwprintf(child, COUNTOF(child), L"%ls\\%ls", path, name);
        child[COUNTOF(child) - 1] = 0;
        walk_scsi(child, depth + 1, st);
    }
    RegCloseKey(h);
}

static void check_identity(void)
{
    static const wchar_t *bios = L"HARDWARE\\DESCRIPTION\\System\\BIOS";
    static const wchar_t *sysinfo = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    SCSISTAT st = { 0, 0, 0 };
    wchar_t val[512], path[MAX_PATH];
    HKEY h;
    size_t i;
    int keys = 0, files = 0;

    /* SMBIOS strings: checked whether or not they say VMware, so a spoof is caught too */
    if (g_smbios_vendor[0] || g_smbios_product[0]) {
        compare_with_smbios(bios, L"SystemManufacturer", g_smbios_vendor, STRONG);
        compare_with_smbios(bios, L"SystemProductName", g_smbios_product, STRONG);
        /* SystemInformation is written by the OS and can lag behind a hardware change */
        compare_with_smbios(sysinfo, L"SystemManufacturer", g_smbios_vendor, WEAK);
        compare_with_smbios(sysinfo, L"SystemProductName", g_smbios_product, WEAK);
    } else {
        emit(INFO, L"No raw SMBIOS strings, registry BIOS values not compared");
    }

    /* disk identity: the SCSI Identifier and Services\disk\Enum strings come from inquiry data */
    walk_scsi(L"HARDWARE\\DEVICEMAP\\Scsi", 0, &st);
    if (g_guest & T_DISK) {
        if (!st.units)
            emit(INFO, L"HARDWARE\\DEVICEMAP\\Scsi lists no logical units to compare");
        else if (st.vmware_ids)
            emit(OK, L"SCSI Identifier values agree with disk inquiry data");
        else
            emit(STRONG, L"Disk inquiry data says VMware, but none of %d SCSI units has a VMware Identifier (%d readable)",
                 st.units, st.ids);

        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\disk\\Enum", 0, KEY_READ, &h) == ERROR_SUCCESS) {
            wchar_t name[64];
            DWORD idx = 0, nlen = COUNTOF(name), type, cb = sizeof(val) - sizeof(wchar_t);
            int found = 0;

            memset(val, 0, sizeof(val));
            while (RegEnumValueW(h, idx++, name, &nlen, NULL, &type, (BYTE *)val, &cb) == ERROR_SUCCESS) {
                if (type == REG_SZ && has_vmware_w(val)) found = 1;
                nlen = COUNTOF(name);
                cb = sizeof(val) - sizeof(wchar_t);
                memset(val, 0, sizeof(val));
            }
            RegCloseKey(h);
            if (found) emit(OK, L"Services\\disk\\Enum agrees with disk inquiry data");
            else emit(STRONG, L"Disk inquiry data says VMware, Services\\disk\\Enum does not");
        } else {
            emit(WEAK, L"Cannot open HKLM\\SYSTEM\\CurrentControlSet\\Services\\disk\\Enum");
        }
    }

    if (!g_guest) {
        emit(INFO, L"No hardware-level VMware signal: VMware-specific expectations skipped.");
        emit(INFO, L"(If the VM masks CPUID and SMBIOS in its .vmx, only the cross-view checks apply.)");
        return;
    }

    /* PCI devices with VMware's vendor ID exist with or without VMware Tools */
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Enum\\PCI", 0, KEY_READ, &h) == ERROR_SUCCESS) {
        wchar_t name[256];
        DWORD idx = 0, len = COUNTOF(name);
        int found = 0;

        while (RegEnumKeyExW(h, idx++, name, &len, NULL, NULL, NULL, NULL) == ERROR_SUCCESS) {
            if (_wcsnicmp(name, L"VEN_15AD", 8) == 0) found = 1;
            len = COUNTOF(name);
        }
        RegCloseKey(h);
        if (found) emit(OK, L"Enum\\PCI lists VMware devices (VEN_15AD)");
        else emit(STRONG, L"VMware guest, but Enum\\PCI lists no VEN_15AD device");
    } else {
        emit(WEAK, L"Cannot open HKLM\\SYSTEM\\CurrentControlSet\\Enum\\PCI");
    }

    /* hide-list items: absence alone proves nothing, VMware Tools may not be installed */
    for (i = 0; i < COUNTOF(k_hide_keys); i++)
        if (!key_hidden(k_hide_keys[i])) keys++;
    for (i = 0; i < COUNTOF(k_hide_paths); i++)
        if (ExpandEnvironmentStringsW(k_hide_paths[i], path, MAX_PATH) && !path_hidden(path)) files++;
    if (keys || files)
        emit(OK, L"%d of %d hide-list keys and %d of %d hide-list paths are visible",
             keys, (int)COUNTOF(k_hide_keys), files, (int)COUNTOF(k_hide_paths));
    else
        emit(WEAK, L"VMware guest, but no hide-list key or path is visible (VMware Tools absent, or hidden)");
}

/* ------------------------------------------------------------------ */
/* 3. registry cross-view                                             */
/* ------------------------------------------------------------------ */

static LONG enum_subkeys(HKEY h, NAMESET *out, DWORD *count)
{
    wchar_t name[256];
    DWORD len = COUNTOF(name), idx = 0;
    LONG rc;

    while ((rc = RegEnumKeyExW(h, idx, name, &len, NULL, NULL, NULL, NULL)) == ERROR_SUCCESS) {
        if (out) ns_add(out, name, len, 0);
        idx++;
        len = COUNTOF(name);
    }
    *count = idx;
    return rc;
}

/*
 * The driver squashes hidden subkeys out of RegNtPostEnumerateKey results but
 * does not handle RegNtQueryKey, so the SubKeys count the key reports stays
 * at the true number while enumeration comes up short.
 */
static void check_subkey_count(const wchar_t *path)
{
    HKEY h;
    DWORD reported = 0, counted = 0;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &h), end = 0;
    int attempt;

    if (rc != ERROR_SUCCESS) {
        emit(INFO, L"HKLM\\%ls: cannot open (error %ld)", path, rc);
        return;
    }
    for (attempt = 0; attempt < 3; attempt++) {     /* retry: the key may change under us */
        rc = RegQueryInfoKeyW(h, NULL, NULL, NULL, &reported, NULL, NULL, NULL, NULL, NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) {
            emit(INFO, L"HKLM\\%ls: cannot query (error %ld)", path, rc);
            RegCloseKey(h);
            return;
        }
        end = enum_subkeys(h, NULL, &counted);
        if (end == ERROR_NO_MORE_ITEMS && counted == reported) {
            emit(OK, L"HKLM\\%ls: %lu subkeys, count and enumeration agree", path, counted);
            RegCloseKey(h);
            return;
        }
        Sleep(100);
    }
    RegCloseKey(h);
    if (end != ERROR_NO_MORE_ITEMS)
        emit(STRONG, L"HKLM\\%ls: enumeration stopped at index %lu with error %ld", path, counted, end);
    else
        emit(STRONG, L"HKLM\\%ls: key reports %lu subkeys, enumeration returns %lu", path, reported, counted);
}

/*
 * Same idea for values: the driver squashes entries out of value
 * enumeration, but the Values count comes from NtQueryKey.
 */
static void check_value_count(const wchar_t *path)
{
    static wchar_t name[16384];
    HKEY h;
    DWORD reported = 0, counted = 0, len;
    LONG rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &h), end = 0;
    int attempt;

    if (rc != ERROR_SUCCESS) {
        emit(INFO, L"HKLM\\%ls: cannot open (error %ld)", path, rc);
        return;
    }
    for (attempt = 0; attempt < 3; attempt++) {
        rc = RegQueryInfoKeyW(h, NULL, NULL, NULL, NULL, NULL, NULL, &reported, NULL, NULL, NULL, NULL);
        if (rc != ERROR_SUCCESS) {
            emit(INFO, L"HKLM\\%ls: cannot query (error %ld)", path, rc);
            RegCloseKey(h);
            return;
        }
        counted = 0;
        len = COUNTOF(name);
        while ((end = RegEnumValueW(h, counted, name, &len, NULL, NULL, NULL, NULL)) == ERROR_SUCCESS) {
            counted++;
            len = COUNTOF(name);
        }
        if (end == ERROR_NO_MORE_ITEMS && counted == reported) {
            emit(OK, L"HKLM\\%ls: %lu values, count and enumeration agree", path, counted);
            RegCloseKey(h);
            return;
        }
        Sleep(100);
    }
    RegCloseKey(h);
    if (end != ERROR_NO_MORE_ITEMS)
        emit(STRONG, L"HKLM\\%ls: value enumeration stopped at index %lu with error %ld", path, counted, end);
    else
        emit(STRONG, L"HKLM\\%ls: key reports %lu values, enumeration returns %lu", path, reported, counted);
}

/* adapter: vmhide_parse.h hands names back through a callback */
static void nameset_cb(void *ctx, const vh_wchar *name, size_t len)
{
    ns_add((NAMESET *)ctx, name, len, 0);
}

/*
 * Save the key to a hive file (the configuration manager writes it straight
 * from its own data, not through per-key enumeration), parse the file
 * ourselves, and compare with what the live API enumerates. Volatile keys
 * are never saved, so only "in the hive but not in the live view" matters.
 */
static void check_hive_crossview(const wchar_t *path)
{
    wchar_t tmpdir[MAX_PATH], tmp[MAX_PATH];
    HKEY h;
    HANDLE f;
    LARGE_INTEGER sz;
    BYTE *data = NULL;
    DWORD got = 0, total = 0, count, missing = 0;
    NAMESET offline = { 0 }, live = { 0 };
    LONG rc;
    size_t i;

    sz.QuadPart = 0;
    rc = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, KEY_READ, &h);
    if (rc != ERROR_SUCCESS) {
        emit(INFO, L"HKLM\\%ls: cannot open for hive save (error %ld)", path, rc);
        return;
    }
    if (!GetTempPathW(MAX_PATH, tmpdir) || !GetTempFileNameW(tmpdir, L"vhd", 0, tmp)) {
        emit(INFO, L"Cannot create a temp file (error %lu)", GetLastError());
        RegCloseKey(h);
        return;
    }
    DeleteFileW(tmp);                               /* RegSaveKeyEx wants to create it */
    rc = RegSaveKeyExW(h, tmp, NULL, REG_LATEST_FORMAT);
    if (rc != ERROR_SUCCESS) {
        emit(INFO, L"HKLM\\%ls: RegSaveKeyEx failed (error %ld)", path, rc);
        RegCloseKey(h);
        DeleteFileW(tmp);
        return;
    }

    f = CreateFileW(tmp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, NULL);
    if (f != INVALID_HANDLE_VALUE && GetFileSizeEx(f, &sz) && sz.QuadPart > 0 &&
        sz.QuadPart < 0x60000000 && (data = (BYTE *)malloc((size_t)sz.QuadPart)) != NULL) {
        while (total < (DWORD)sz.QuadPart &&
               ReadFile(f, data + total, (DWORD)sz.QuadPart - total, &got, NULL) && got)
            total += got;
    }
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    DeleteFileW(tmp);

    if (!data || total != (DWORD)sz.QuadPart || !vh_hive_root_subkeys(data, total, nameset_cb, &offline)) {
        emit(INFO, L"HKLM\\%ls: saved hive could not be read or parsed", path);
    } else {
        enum_subkeys(h, &live, &count);
        for (i = 0; i < offline.n; i++) {
            if (ns_has(&live, offline.v[i])) continue;
            missing++;
            emit(STRONG, L"HKLM\\%ls\\%ls is in the saved hive but not in the live enumeration",
                 path, offline.v[i]);
        }
        if (!missing)
            emit(OK, L"HKLM\\%ls: all %lu subkeys of the saved hive are visible live",
                 path, (unsigned long)offline.n);
    }
    free(data);
    ns_free(&offline);
    ns_free(&live);
    RegCloseKey(h);
}

/* ------------------------------------------------------------------ */
/* 4. file system cross-view                                          */
/* ------------------------------------------------------------------ */

#define SHARE_ALL (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)

/* directories that hold hidden entries: the driver files, the DLLs, and the two VMware trees */
static const wchar_t *k_watch_dirs[] = {
    L"%SystemRoot%\\System32\\drivers",
    L"%SystemRoot%\\System32",
    L"%ProgramFiles%",
    L"%CommonProgramFiles%",
};

static void join_path(wchar_t *out, size_t cch, const wchar_t *dir, const wchar_t *name)
{
    _snwprintf(out, cch, L"%ls\\%ls", dir, name);
    out[cch - 1] = 0;
}

/* what FindFirstFile returns (FileBothDirectoryInformation, one of the classes the driver edits) */
static int list_directory(const wchar_t *dir, NAMESET *out)
{
    wchar_t pattern[MAX_PATH * 2];
    WIN32_FIND_DATAW fd;
    HANDLE h;

    join_path(pattern, COUNTOF(pattern), dir, L"*");
    h = FindFirstFileExW(pattern, FindExInfoStandard, &fd, FindExSearchNameMatch, NULL, 0);
    if (h == INVALID_HANDLE_VALUE) return 0;
    do {
        ns_add(out, fd.cFileName, wcslen(fd.cFileName), 0);
        if (fd.cAlternateFileName[0])               /* the MFT may hand back the 8.3 name */
            ns_add(out, fd.cAlternateFileName, wcslen(fd.cAlternateFileName), 0);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    return 1;
}

/* list a directory with NtQueryDirectoryFile and an explicit information class */
static int list_directory_class(const wchar_t *dir, ULONG info_class, ULONG len_off, ULONG name_off, NAMESET *out)
{
    typedef LONG (WINAPI *NTQDF)(HANDLE, HANDLE, PVOID, PVOID, PVOID, PVOID, ULONG, ULONG, BOOLEAN, PVOID, BOOLEAN);
    struct { ULONG_PTR Status; ULONG_PTR Information; } iosb;
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    NTQDF query = ntdll ? (NTQDF)(void *)GetProcAddress(ntdll, "NtQueryDirectoryFile") : NULL;
    const ULONG bufsize = 1 << 16;
    BYTE *buf;
    HANDLE h;
    LONG status = -1;
    int first = 1, batches = 0;

    if (!query) return 0;
    h = CreateFileW(dir, FILE_LIST_DIRECTORY, SHARE_ALL, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    buf = (BYTE *)malloc(bufsize);
    while (buf) {
        ULONG valid;

        memset(&iosb, 0, sizeof(iosb));
        status = query(h, NULL, NULL, NULL, &iosb, buf, bufsize, info_class, FALSE, NULL, (BOOLEAN)first);
        first = 0;
        if (status < 0) break;
        batches++;
        /* trust the returned length, not the buffer size, and clamp it: a
           minifilter that edits this buffer also sets Information */
        valid = (ULONG)(iosb.Information > bufsize ? bufsize : iosb.Information);
        if (!valid) break;          /* a filter that empties the buffer must not spin us */
        vh_dirinfo_walk(buf, valid, len_off, name_off, nameset_cb, out);
    }
    free(buf);
    CloseHandle(h);
    /*
     * Accept either ending. A filter that removes the only entry of a batch
     * can close the enumeration with STATUS_NO_MORE_ENTRIES instead of
     * STATUS_NO_MORE_FILES; treating that as a failed listing would turn the
     * clearest case of hiding into a quiet "cannot list".
     */
    return batches > 0 && ((DWORD)status == 0x80000006 || (DWORD)status == 0x8000001A);
}

/* names the given information class returns that FindFirstFile does not */
static int diff_views(const wchar_t *dir, ULONG info_class, ULONG len_off, ULONG name_off, NAMESET *only)
{
    NAMESET nt = { 0 }, win = { 0 };
    size_t i;
    int ok = list_directory_class(dir, info_class, len_off, name_off, &nt);

    /* if the class listing works and FindFirstFile returns nothing at all,
       every name it found is hidden, not merely some of them */
    if (ok && !list_directory(dir, &win) && !not_found(GetLastError())) ok = 0;
    for (i = 0; ok && i < nt.n; i++)
        if (!ns_has(&win, nt.v[i])) ns_add(only, nt.v[i], wcslen(nt.v[i]), 0);
    ns_free(&nt);
    ns_free(&win);
    return ok;
}

/*
 * The minifilter edits three directory information classes (FileBoth-,
 * FileIdBoth- and FileFullDirectoryInformation). The same directory asked
 * for with a class it does not edit returns the full list. Needs no
 * privilege and no raw volume access.
 */
static void check_directory_views(const wchar_t *dir)
{
    static const struct { ULONG info_class, len_off, name_off; const wchar_t *label; } classes[] = {
        { 1,  60, 64, L"FileDirectoryInformation" },
        { 12, 8,  12, L"FileNamesInformation" },
    };
    size_t c, i;

    for (c = 0; c < COUNTOF(classes); c++) {
        NAMESET a = { 0 }, b = { 0 };
        wchar_t path[MAX_PATH * 2];
        int hidden = 0;

        if (!diff_views(dir, classes[c].info_class, classes[c].len_off, classes[c].name_off, &a)) {
            emit(INFO, L"%ls: cannot list with %ls", dir, classes[c].label);
            ns_free(&a);
            continue;
        }
        if (a.n) {                                  /* ask again, so a file deleted mid-listing is not reported */
            Sleep(200);
            diff_views(dir, classes[c].info_class, classes[c].len_off, classes[c].name_off, &b);
        }
        for (i = 0; i < a.n; i++) {
            if (!ns_has(&b, a.v[i])) continue;
            hidden++;
            join_path(path, COUNTOF(path), dir, a.v[i]);
            emit(STRONG, L"%ls is returned by %ls but not by FindFirstFile (open by path: %ls)", path,
                 classes[c].label, path_hidden(path) ? L"not found" : L"ok");
        }
        if (!hidden) emit(OK, L"%ls: %ls and FindFirstFile agree", dir, classes[c].label);
        ns_free(&a);
        ns_free(&b);
    }
}

typedef struct { wchar_t path[MAX_PATH]; HANDLE h; DWORDLONG frn; NAMESET mft; } WATCHDIR;
typedef struct { DWORDLONG frn; const wchar_t *name; } FILECAND;

#define MAX_WATCH 8
#define MAX_CAND 256

/*
 * A directory the driver hides as a whole tree cannot be opened by name at
 * all, so it never reaches the watch list and the comparison above never
 * runs. Record it here instead and let the MFT prove it exists: its parent
 * is not hidden, so a record naming it under that parent is a contradiction.
 */
typedef struct { DWORDLONG parent_frn; wchar_t name[MAX_PATH]; wchar_t path[MAX_PATH]; int in_mft; } GHOSTDIR;

typedef struct {
    WATCHDIR *watch;
    size_t nwatch;
    GHOSTDIR *ghosts;
    size_t nghosts;
    FILECAND *cands;
    size_t ncand;
    const wchar_t *const *names;
    size_t nnames;
} USNCTX;

/* one call per MFT record: record it if it sits in a watched directory, and
   note its file ID if its name is on the hide list */
static void usn_record_cb(void *ctx, const vh_wchar *name, size_t len, uint64_t frn, uint64_t parent)
{
    USNCTX *u = (USNCTX *)ctx;
    size_t w, j;

    for (w = 0; w < u->nwatch; w++)
        if (parent == u->watch[w].frn) ns_add(&u->watch[w].mft, name, len, frn);
    for (w = 0; w < u->nghosts; w++)
        if (parent == u->ghosts[w].parent_frn && wcslen(u->ghosts[w].name) == len &&
            _wcsnicmp(name, u->ghosts[w].name, len) == 0)
            u->ghosts[w].in_mft = 1;
    for (j = 0; j < u->nnames; j++)
        if (wcslen(u->names[j]) == len && _wcsnicmp(name, u->names[j], len) == 0 &&
            u->ncand < MAX_CAND) {
            u->cands[u->ncand].frn = frn;
            u->cands[u->ncand].name = u->names[j];
            u->ncand++;
        }
}

/* remember a directory that would not open, with the file ID of its parent */
static void add_ghost(GHOSTDIR *ghosts, size_t *n, const wchar_t *path)
{
    GHOSTDIR *g = &ghosts[*n];
    BY_HANDLE_FILE_INFORMATION bi;
    wchar_t parent[MAX_PATH];
    const wchar_t *leaf = wcsrchr(path, L'\\');
    HANDLE h;

    if (!leaf || leaf == path) return;
    memset(g, 0, sizeof(*g));
    if ((size_t)(leaf - path) >= MAX_PATH) return;
    wcsncpy(parent, path, (size_t)(leaf - path));
    parent[leaf - path] = 0;
    h = CreateFileW(parent, FILE_READ_ATTRIBUTES, SHARE_ALL, NULL, OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (h == INVALID_HANDLE_VALUE) return;          /* parent hidden too: nothing to compare against */
    if (GetFileInformationByHandle(h, &bi)) {
        g->parent_frn = ((DWORDLONG)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
        wcscpy(g->name, leaf + 1);
        wcscpy(g->path, path);
        (*n)++;
    }
    CloseHandle(h);
}

static HANDLE open_by_id(HANDLE hint, DWORDLONG frn, DWORD *err)
{
    FILE_ID_DESCRIPTOR id;
    HANDLE f;

    memset(&id, 0, sizeof(id));
    id.dwSize = sizeof(id);
    id.Type = FileIdType;
    id.FileId.QuadPart = (LONGLONG)frn;
    f = OpenFileById(hint, &id, FILE_READ_ATTRIBUTES, SHARE_ALL, NULL, FILE_FLAG_BACKUP_SEMANTICS);
    *err = f == INVALID_HANDLE_VALUE ? GetLastError() : 0;
    return f;
}

/*
 * Walk every in-use MFT record with FSCTL_ENUM_USN_DATA. This is a volume
 * control request, not IRP_MJ_DIRECTORY_CONTROL and not a create by name,
 * so neither of the minifilter's two hooks sees it.
 */
static void check_ntfs_crossview(const wchar_t *const *dirs, size_t ndirs,
                                 const wchar_t *const *names, size_t nnames)
{
    struct { DWORDLONG StartFileReferenceNumber; LONGLONG LowUsn; LONGLONG HighUsn; } med = { 0, 0, MAXLONGLONG };
    static WATCHDIR watch[MAX_WATCH];
    static GHOSTDIR ghosts[MAX_WATCH];
    static FILECAND cands[MAX_CAND];
    wchar_t sysdir[MAX_PATH], root[8], volpath[16], fsname[32] = L"", path[1024];
    USNCTX uctx;
    size_t nwatch = 0, nghosts = 0, ncand = 0, i, w;
    DWORD n = 0, records = 0, err;
    const DWORD bufsize = 1 << 20;
    HANDLE vol, f;
    BYTE *buf;

    GetSystemDirectoryW(sysdir, MAX_PATH);
    _snwprintf(root, COUNTOF(root), L"%lc:\\", sysdir[0]);
    _snwprintf(volpath, COUNTOF(volpath), L"\\\\.\\%lc:", sysdir[0]);
    if (!GetVolumeInformationW(root, NULL, 0, NULL, NULL, NULL, fsname, COUNTOF(fsname)) ||
        _wcsicmp(fsname, L"NTFS") != 0) {
        emit(INFO, L"System volume is \"%ls\", not NTFS: MFT cross-view skipped", fsname);
        return;
    }

    if (ndirs > MAX_WATCH) ndirs = MAX_WATCH;
    for (i = 0; i < ndirs; i++) {
        WATCHDIR *wd = &watch[nwatch];
        BY_HANDLE_FILE_INFORMATION bi;

        memset(wd, 0, sizeof(*wd));
        if (!ExpandEnvironmentStringsW(dirs[i], wd->path, MAX_PATH)) continue;
        if (towupper(wd->path[0]) != towupper(sysdir[0])) continue;     /* only the system volume is walked */
        wd->h = CreateFileW(wd->path, FILE_READ_ATTRIBUTES, SHARE_ALL, NULL, OPEN_EXISTING,
                            FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (wd->h == INVALID_HANDLE_VALUE) {
            if (not_found(GetLastError()) && nghosts < MAX_WATCH) add_ghost(ghosts, &nghosts, wd->path);
            continue;
        }
        if (!GetFileInformationByHandle(wd->h, &bi)) {
            CloseHandle(wd->h);
            continue;
        }
        wd->frn = ((DWORDLONG)bi.nFileIndexHigh << 32) | bi.nFileIndexLow;
        nwatch++;
    }

    vol = CreateFileW(volpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    buf = (BYTE *)malloc(bufsize);
    if ((!nwatch && !nghosts) || vol == INVALID_HANDLE_VALUE || !buf) {
        emit(INFO, L"Cannot open volume %ls or the watched directories (error %lu)", volpath, GetLastError());
        if (vol != INVALID_HANDLE_VALUE) CloseHandle(vol);
        free(buf);
        for (w = 0; w < nwatch; w++) CloseHandle(watch[w].h);
        return;
    }

    uctx.watch = watch;
    uctx.nwatch = nwatch;
    uctx.ghosts = ghosts;
    uctx.nghosts = nghosts;
    uctx.cands = cands;
    uctx.ncand = 0;
    uctx.names = names;
    uctx.nnames = nnames;
    for (;;) {
        if (!DeviceIoControl(vol, FSCTL_ENUM_USN_DATA, &med, sizeof(med), buf, bufsize, &n, NULL)) {
            err = GetLastError();
            break;
        }
        if (n <= 8) {
            err = ERROR_HANDLE_EOF;
            break;
        }
        records += vh_usn_walk(buf, n, usn_record_cb, &uctx);
        memcpy(&med.StartFileReferenceNumber, buf, 8);
    }
    if (err != ERROR_HANDLE_EOF)
        emit(INFO, L"MFT walk ended early (error %lu) after %lu records", err, records);
    ncand = uctx.ncand;
    free(buf);
    CloseHandle(vol);

    for (w = 0; w < nghosts; w++) {
        if (ghosts[w].in_mft)
            emit(STRONG, L"%ls is a directory in the MFT but opening it by name says not found",
                 ghosts[w].path);
        else
            emit(INFO, L"%ls does not exist, in the MFT or by name", ghosts[w].path);
    }

    /* (a) entries the MFT places in each watched directory vs. what a listing returns */
    for (w = 0; w < nwatch; w++) {
        NAMESET listed = { 0 };
        int hidden = 0;

        if (!list_directory(watch[w].path, &listed)) {
            DWORD e = GetLastError();

            if (watch[w].mft.n && not_found(e))
                emit(STRONG, L"%ls holds %lu entries in the MFT but lists as not found",
                     watch[w].path, (unsigned long)watch[w].mft.n);
            else
                emit(INFO, L"%ls: cannot list (error %lu)", watch[w].path, e);
            ns_free(&listed);
            continue;
        }
        for (i = 0; i < watch[w].mft.n; i++) {
            if (ns_has(&listed, watch[w].mft.v[i])) continue;
            f = open_by_id(watch[w].h, watch[w].mft.ids[i], &err);
            if (f == INVALID_HANDLE_VALUE && err == ERROR_INVALID_PARAMETER)
                continue;                           /* stale ID: deleted while we walked */
            hidden++;
            join_path(path, COUNTOF(path), watch[w].path, watch[w].mft.v[i]);
            emit(STRONG, L"%ls is in the MFT but not in the directory listing (open by ID: %ls, by path: %ls)",
                 path, f != INVALID_HANDLE_VALUE ? L"ok" : not_found(err) ? L"not found" : L"error",
                 path_hidden(path) ? L"not found" : L"ok");
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
        }
        if (!hidden)
            emit(OK, L"%ls: all %lu MFT entries appear in the directory listing", watch[w].path,
                 (unsigned long)watch[w].mft.n);
        ns_free(&listed);
    }

    /* (b) hide-list file names anywhere on the volume: open by ID, then look the path up by name */
    for (i = 0; i < ncand; i++) {
        f = open_by_id(watch[0].h, cands[i].frn, &err);
        if (f == INVALID_HANDLE_VALUE) {
            if (not_found(err))
                emit(STRONG, L"MFT has %ls (file ID 0x%llx) but open-by-ID says not found",
                     cands[i].name, cands[i].frn);
            else if (err != ERROR_INVALID_PARAMETER)
                emit(INFO, L"MFT has %ls (file ID 0x%llx), open-by-ID failed with error %lu",
                     cands[i].name, cands[i].frn, err);
            continue;
        }
        if (GetFinalPathNameByHandleW(f, path, COUNTOF(path), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) &&
            path_hidden(path))
            emit(STRONG, L"%ls opens by file ID but not by name", path);
        CloseHandle(f);
    }
    emit(INFO, L"%lu MFT records walked, %lu hide-list file names found and checked by file ID",
         records, (unsigned long)ncand);

    for (w = 0; w < nwatch; w++) {
        ns_free(&watch[w].mft);
        CloseHandle(watch[w].h);
    }
}

/* ------------------------------------------------------------------ */
/* 5. registered minifilters                                          */
/* ------------------------------------------------------------------ */

/* minifilters that ship with Windows 10/11; extend with your own baseline */
static const wchar_t *k_known_filters[] = {
    L"bindflt", L"cldflt", L"FileCrypt", L"FileInfo", L"luafv", L"npsvctrig", L"storqosflt",
    L"wcifs", L"Wof", L"WdFilter", L"applockerfltr", L"bfs", L"UCPD", L"UnionFS", L"wcnfs",
    L"WIMMount", L"MsSecFlt", L"iorate", L"Dedup", L"SysmonDrv",
};

/* filter/service names attributed to VMware-artifact hiding; extend as needed */
static const wchar_t *k_named_hiders[] = {
    L"invis",
};

static void check_one_filter(const FILTER_AGGREGATE_STANDARD_INFORMATION *fi)
{
    wchar_t name[128] = L"", alt[32] = L"", key[300], image[MAX_PATH], w32[MAX_PATH * 2] = L"?";
    const BYTE *base = (const BYTE *)fi;
    unsigned long altitude;
    size_t len, i;
    int known = 0, key_gone, have_path;

    if (!(fi->Flags & FLTFL_ASI_IS_MINIFILTER)) return;
    len = fi->Type.MiniFilter.FilterNameLength / sizeof(wchar_t);
    if (len >= COUNTOF(name)) len = COUNTOF(name) - 1;
    memcpy(name, base + fi->Type.MiniFilter.FilterNameBufferOffset, len * sizeof(wchar_t));
    name[len] = 0;
    len = fi->Type.MiniFilter.FilterAltitudeLength / sizeof(wchar_t);
    if (len >= COUNTOF(alt)) len = COUNTOF(alt) - 1;
    memcpy(alt, base + fi->Type.MiniFilter.FilterAltitudeBufferOffset, len * sizeof(wchar_t));
    alt[len] = 0;
    altitude = wcstoul(alt, NULL, 10);

    for (i = 0; i < COUNTOF(k_known_filters); i++)
        if (_wcsicmp(name, k_known_filters[i]) == 0) known = 1;
    for (i = 0; i < COUNTOF(k_named_hiders); i++)
        if (_wcsicmp(name, k_named_hiders[i]) == 0)
            emit(STRONG, L"minifilter %ls is a name attributed to VMware-artifact hiding", name);

    /* every minifilter loads from a service key and an image file: both must be visible */
    _snwprintf(key, COUNTOF(key), L"SYSTEM\\CurrentControlSet\\Services\\%ls", name);
    key[COUNTOF(key) - 1] = 0;
    key_gone = key_hidden(key);
    if (key_gone || reg_string(key, L"ImagePath", image, COUNTOF(image)) != ERROR_SUCCESS) {
        _snwprintf(image, COUNTOF(image), L"system32\\drivers\\%ls.sys", name);
        image[COUNTOF(image) - 1] = 0;
    }
    have_path = to_win32_path(image, w32, COUNTOF(w32));

    if (known)
        emit(OK, L"minifilter %-16ls altitude %-10ls instances %lu", name, alt,
             fi->Type.MiniFilter.NumberOfInstances);
    else if (altitude >= 320000 && altitude <= 329999)
        /* the driver registers in the FSFilter Anti-Virus range; scan this image with the YARA rule */
        emit(WEAK, L"minifilter %ls at anti-virus altitude %ls is not on the baseline, image %ls", name, alt, w32);
    else
        emit(INFO, L"minifilter %ls altitude %ls is not on the baseline, image %ls", name, alt, w32);

    if (key_gone)
        emit(STRONG, L"minifilter %ls is registered but its service key is not visible", name);
    else if (have_path && path_hidden(w32))
        emit(STRONG, L"minifilter %ls is registered but its image file is not visible: %ls", name, w32);
}

static void check_minifilters(void)
{
    static BYTE buf[4096];
    HANDLE find;
    DWORD ret = 0;
    HRESULT hr = FilterFindFirst(FilterAggregateStandardInformation, buf, sizeof(buf), &ret, &find);

    if (FAILED(hr)) {
        emit(INFO, L"FilterFindFirst failed (0x%08lx)", (unsigned long)hr);
        return;
    }
    do {
        const FILTER_AGGREGATE_STANDARD_INFORMATION *fi = (const FILTER_AGGREGATE_STANDARD_INFORMATION *)buf;

        for (;;) {
            check_one_filter(fi);
            if (!fi->NextEntryOffset) break;
            fi = (const FILTER_AGGREGATE_STANDARD_INFORMATION *)((const BYTE *)fi + fi->NextEntryOffset);
        }
        hr = FilterFindNext(find, FilterAggregateStandardInformation, buf, sizeof(buf), &ret);
    } while (SUCCEEDED(hr));
    FilterFindClose(find);
}

/* ------------------------------------------------------------------ */
/* 6. create probes (opt-in, --probe)                                 */
/* ------------------------------------------------------------------ */

/*
 * The driver fails RegNtPreCreateKeyEx and IRP_MJ_CREATE on hide-list paths
 * with STATUS_OBJECT_NAME_NOT_FOUND. A create whose parent exists can
 * succeed, report "already exists" or be denied, but it can never
 * legitimately say "not found". Only a clean guest without VMware Tools is
 * written to, and what is created there is removed at once.
 */
static void check_create_probes(void)
{
    static const wchar_t *key = L"SOFTWARE\\VMware, Inc.";
    wchar_t dir[MAX_PATH];
    HKEY h;
    DWORD disp = 0, err;
    LONG rc;

    rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, key, 0, NULL, REG_OPTION_VOLATILE, KEY_READ, NULL, &h, &disp);
    if (rc == ERROR_SUCCESS) {
        RegCloseKey(h);
        if (disp == REG_CREATED_NEW_KEY) RegDeleteKeyW(HKEY_LOCAL_MACHINE, key);
        emit(OK, L"Create probe HKLM\\%ls: %ls", key,
             disp == REG_CREATED_NEW_KEY ? L"did not exist (created, removed)" : L"exists and opens");
    } else if (not_found((DWORD)rc)) {
        emit(STRONG, L"Creating HKLM\\%ls fails with \"not found\" although HKLM\\SOFTWARE exists", key);
    } else {
        emit(INFO, L"Create probe HKLM\\%ls: error %ld", key, rc);
    }

    if (!ExpandEnvironmentStringsW(L"%ProgramFiles%\\VMware", dir, MAX_PATH)) return;
    if (CreateDirectoryW(dir, NULL)) {
        RemoveDirectoryW(dir);
        emit(OK, L"Create probe %ls: did not exist (created, removed)", dir);
        return;
    }
    err = GetLastError();
    if (err == ERROR_ALREADY_EXISTS)
        emit(OK, L"Create probe %ls: exists", dir);
    else if (not_found(err))
        emit(STRONG, L"Creating %ls fails with \"not found\" although its parent exists", dir);
    else
        emit(INFO, L"Create probe %ls: error %lu", dir, err);
}

/* ------------------------------------------------------------------ */

#ifndef VMHIDE_NO_MAIN

int main(int argc, char **argv)
{
    static const wchar_t *subkey_count_keys[] = {
        L"SOFTWARE",
        L"SOFTWARE\\WOW6432Node",
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SYSTEM\\CurrentControlSet\\Services",
        L"SYSTEM\\ControlSet001\\Services",
        L"SYSTEM\\CurrentControlSet\\Enum\\PCI",
        L"SYSTEM\\CurrentControlSet\\Enum\\SCSI",
    };
    static const wchar_t *value_count_keys[] = {
        L"HARDWARE\\DESCRIPTION\\System",                   /* SystemBiosVersion, VideoBiosVersion */
        L"HARDWARE\\DESCRIPTION\\System\\BIOS",
        L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation",
        L"SYSTEM\\CurrentControlSet\\Services\\disk\\Enum",
    };
    static const wchar_t *hive_keys[] = {
        L"SYSTEM\\CurrentControlSet\\Services",
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
        L"SOFTWARE\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
    };
    int deep = 0, probe = 0, i;
    size_t k;

    for (i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--deep") == 0) deep = 1;
        if (strcmp(argv[i], "--probe") == 0) probe = 1;
    }

    if (!is_elevated()) {
        wprintf(L"Run this test from an elevated prompt.\n");
        return 3;
    }

    section(L"Ground truth (not routed through the registry or file system filters)");
    check_cpuid();
    check_smbios();
    check_disk();
    check_modules();
    check_code_integrity();

    section(L"Identity values: registry vs. hardware");
    check_identity();

    section(L"Registry: counts reported by the key vs. enumeration");
    for (k = 0; k < COUNTOF(subkey_count_keys); k++) check_subkey_count(subkey_count_keys[k]);
    for (k = 0; k < COUNTOF(value_count_keys); k++) check_value_count(value_count_keys[k]);

    section(L"Registry: saved hive vs. live enumeration");
    if (!enable_privilege(L"SeBackupPrivilege")) {
        emit(INFO, L"SeBackupPrivilege not available, hive cross-view skipped");
    } else {
        for (k = 0; k < COUNTOF(hive_keys); k++) check_hive_crossview(hive_keys[k]);
        if (deep) check_hive_crossview(L"SOFTWARE");
        else emit(INFO, L"HKLM\\SOFTWARE hive not compared (pass --deep)");
    }

    section(L"File system: directory information classes");
    for (k = 0; k < COUNTOF(k_watch_dirs); k++) {
        wchar_t dir[MAX_PATH];
        if (ExpandEnvironmentStringsW(k_watch_dirs[k], dir, MAX_PATH)) check_directory_views(dir);
    }

    section(L"File system: MFT vs. directory listing and path lookup");
    check_ntfs_crossview(k_watch_dirs, COUNTOF(k_watch_dirs), k_mft_names, COUNTOF(k_mft_names));

    section(L"Registered minifilters");
    check_minifilters();

    section(L"Create probes");
    if (probe) check_create_probes();
    else emit(INFO, L"Skipped (pass --probe; may briefly create one registry key and one directory)");

    section(L"Verdict");
    if (g_strong) {
        wprintf(L"DETECTED: %d strong and %d weak findings. Something is filtering what user mode sees.\n",
                g_strong, g_weak);
        return 2;
    }
    if (g_weak) {
        wprintf(L"SUSPICIOUS: %d weak findings, no direct contradiction.\n", g_weak);
        return 1;
    }
    wprintf(L"CLEAN: every view agreed.\n");
    return 0;
}

#endif /* VMHIDE_NO_MAIN */

/*
 * sim_crossview.c - positive control for the cross-view checks in
 * vmhide_detect.c, without the malware and without a VMware guest.
 *
 * The problem this solves: vmhide_detect.c reports nothing on a clean
 * machine, which tells you it does not false-positive but says nothing
 * about whether it would catch anything. To know that, the checks have to
 * be shown a machine where something really is hidden.
 *
 * So this harness creates its own artifacts in scratch locations, then
 * hides them in user mode from exactly the APIs the driver's two filters
 * sit on, and leaves every other path alone:
 *
 *   hidden from (what the driver intercepts)   left alone (how we catch it)
 *   -----------------------------------------  ----------------------------
 *   RegOpenKeyEx     (RegNtPreOpenKeyEx)       RegQueryInfoKey  (counts)
 *   RegEnumKeyEx     (RegNtPostEnumerateKey)   RegSaveKeyEx     (offline hive)
 *   RegEnumValue     (RegNtPostEnumerateValue) NtQueryDirectoryFile, other classes
 *   FindFirstFile    (IRP_MJ_DIRECTORY_CONTROL) FSCTL_ENUM_USN_DATA (the MFT)
 *   CreateFile       (IRP_MJ_CREATE)           OpenFileById
 *   GetFileAttributes(IRP_MJ_CREATE)
 *
 * That is the same shape of blind spot the kernel driver has, so a check
 * that fires here is a check that would fire on the real thing. It is NOT
 * proof that the driver is detectable: only an infected guest shows that.
 * What it proves is that the comparison logic, the thresholds and the
 * reporting work, and that they stay quiet when nothing is hidden.
 *
 * Nothing here filters anything for any other process. The interception is
 * a macro over this one binary's own imports.
 *
 * Build (MSVC, x64 developer prompt, from the repository root):
 *     cl /nologo /W4 /O2 /I. test\sim_crossview.c
 * Run elevated:
 *     sim_crossview.exe
 *
 * Exit code 0 if every check behaved; 1 if any did not; 2 if it could not run.
 */

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

/* ------------------------------------------------------------------ */
/* the simulated filter                                               */
/* ------------------------------------------------------------------ */

static int g_sim;                       /* 0 = pass everything through */
static const wchar_t *g_hidden_names[8];
static size_t g_hidden_count;
static wchar_t g_hidden_dir[MAX_PATH];  /* names are hidden only under this directory */
static wchar_t g_hidden_tree[MAX_PATH]; /* ...and this whole subtree is denied outright */
static wchar_t g_hidden_key[256];       /* ...and names only under this HKLM subkey */

static int sim_name_hidden(const wchar_t *name)
{
    size_t i;

    if (!g_sim || !name) return 0;
    for (i = 0; i < g_hidden_count; i++)
        if (_wcsicmp(name, g_hidden_names[i]) == 0) return 1;
    return 0;
}

/* the last component of a path */
static const wchar_t *sim_leaf(const wchar_t *path)
{
    const wchar_t *slash = wcsrchr(path, L'\\');

    return slash ? slash + 1 : path;
}

static int sim_under(const wchar_t *path, const wchar_t *root)
{
    size_t n;

    if (!root[0]) return 0;
    n = wcslen(root);
    if (_wcsnicmp(path, root, n) != 0) return 0;
    return path[n] == 0 || path[n] == L'\\';
}

static int sim_path_hidden(const wchar_t *path)
{
    if (!g_sim || !path) return 0;
    if (sim_under(path, g_hidden_tree)) return 1;   /* whole tree: IRP_MJ_CREATE denied */
    return sim_name_hidden(sim_leaf(path)) && sim_under(path, g_hidden_dir);
}

static int sim_subkey_hidden(const wchar_t *keypath)
{
    if (!g_sim || !keypath || !g_hidden_key[0]) return 0;
    if (_wcsnicmp(keypath, g_hidden_key, wcslen(g_hidden_key)) != 0) return 0;
    return sim_name_hidden(sim_leaf(keypath));
}

/* --- registry: open is denied, enumeration is squashed and re-indexed --- */

static LSTATUS sim_RegOpenKeyExW(HKEY root, LPCWSTR path, DWORD opts, REGSAM sam, PHKEY out)
{
    if (root == HKEY_LOCAL_MACHINE && sim_subkey_hidden(path)) return ERROR_FILE_NOT_FOUND;
    return RegOpenKeyExW(root, path, opts, sam, out);
}

/*
 * The driver shortens the enumeration and keeps the indexes contiguous, so
 * the caller never sees a gap. Reproduced here by mapping the requested
 * index onto the n-th visible subkey.
 */
static LSTATUS sim_RegEnumKeyExW(HKEY key, DWORD index, LPWSTR name, LPDWORD cch,
                                 LPDWORD reserved, LPWSTR cls, LPDWORD ccls, PFILETIME ft)
{
    DWORD real = 0, visible = 0, cap = *cch;
    LSTATUS rc;

    if (!g_sim) return RegEnumKeyExW(key, index, name, cch, reserved, cls, ccls, ft);
    for (;; real++) {
        *cch = cap;
        rc = RegEnumKeyExW(key, real, name, cch, reserved, cls, ccls, ft);
        if (rc != ERROR_SUCCESS) return rc;
        if (sim_name_hidden(name)) continue;
        if (visible++ == index) return ERROR_SUCCESS;
    }
}

static LSTATUS sim_RegEnumValueW(HKEY key, DWORD index, LPWSTR name, LPDWORD cch,
                                 LPDWORD reserved, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    DWORD real = 0, visible = 0, cap = *cch, cbcap = cb ? *cb : 0;
    LSTATUS rc;

    if (!g_sim) return RegEnumValueW(key, index, name, cch, reserved, type, data, cb);
    for (;; real++) {
        *cch = cap;
        if (cb) *cb = cbcap;
        rc = RegEnumValueW(key, real, name, cch, reserved, type, data, cb);
        if (rc != ERROR_SUCCESS) return rc;
        if (sim_name_hidden(name)) continue;
        if (visible++ == index) return ERROR_SUCCESS;
    }
}

/* --- file system: create is denied, listings drop the entry --- */

static DWORD sim_GetFileAttributesW(LPCWSTR path)
{
    if (sim_path_hidden(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_FILE_ATTRIBUTES;
    }
    return GetFileAttributesW(path);
}

static HANDLE sim_CreateFileW(LPCWSTR path, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                              DWORD disp, DWORD flags, HANDLE tmpl)
{
    if (sim_path_hidden(path)) {
        SetLastError(ERROR_FILE_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    return CreateFileW(path, access, share, sa, disp, flags, tmpl);
}

static HANDLE sim_FindFirstFileExW(LPCWSTR pattern, FINDEX_INFO_LEVELS level, LPVOID fd,
                                   FINDEX_SEARCH_OPS op, LPVOID filter, DWORD flags)
{
    WIN32_FIND_DATAW *out = (WIN32_FIND_DATAW *)fd;
    HANDLE h;

    if (sim_path_hidden(pattern)) {     /* a denied tree cannot be listed at all */
        SetLastError(ERROR_PATH_NOT_FOUND);
        return INVALID_HANDLE_VALUE;
    }
    h = FindFirstFileExW(pattern, level, fd, op, filter, flags);
    if (h == INVALID_HANDLE_VALUE || !g_sim) return h;
    while (sim_name_hidden(out->cFileName)) {
        if (!FindNextFileW(h, out)) {
            FindClose(h);
            SetLastError(ERROR_FILE_NOT_FOUND);
            return INVALID_HANDLE_VALUE;
        }
    }
    return h;
}

static BOOL sim_FindNextFileW(HANDLE h, LPWIN32_FIND_DATAW fd)
{
    for (;;) {
        if (!FindNextFileW(h, fd)) return FALSE;
        if (!sim_name_hidden(fd->cFileName)) return TRUE;
    }
}

/* Everything below this line sees the simulated view. */
#define RegOpenKeyExW      sim_RegOpenKeyExW
#define RegEnumKeyExW      sim_RegEnumKeyExW
#define RegEnumValueW      sim_RegEnumValueW
#define GetFileAttributesW sim_GetFileAttributesW
#define CreateFileW        sim_CreateFileW
#define FindFirstFileExW   sim_FindFirstFileExW
#define FindNextFileW      sim_FindNextFileW

#define VMHIDE_NO_MAIN
#include "../vmhide_detect.c"

/* ------------------------------------------------------------------ */
/* scratch artifacts                                                  */
/* ------------------------------------------------------------------ */

#define SCRATCH_KEY L"SOFTWARE\\vmhide_selftest"
#define HIDDEN_SUB  L"hidden_sub"
#define HIDDEN_VAL  L"hidden_val"
#define HIDDEN_FILE L"hidden_file.sys"
#define HIDDEN_TREE L"hidden_tree"
#define TREE_FILE   L"inside_tree.sys"

static const wchar_t *k_subkeys[] = { L"visible_a", HIDDEN_SUB, L"visible_b" };
static const wchar_t *k_values[] = { L"visible_one", HIDDEN_VAL, L"visible_two" };
static const wchar_t *k_files[] = { L"visible_a.sys", HIDDEN_FILE, L"visible_b.sys" };

static wchar_t g_dir[MAX_PATH];
static wchar_t g_tree[MAX_PATH];

static int make_artifacts(void)
{
    wchar_t path[MAX_PATH * 2], tmp[MAX_PATH];
    HKEY key, sub;
    size_t i;
    LONG rc;

    rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, SCRATCH_KEY, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &key, NULL);
    if (rc != ERROR_SUCCESS) {
        wprintf(L"cannot create HKLM\\%ls (error %ld); run elevated\n", SCRATCH_KEY, rc);
        return 0;
    }
    for (i = 0; i < COUNTOF(k_subkeys); i++) {
        if (RegCreateKeyExW(key, k_subkeys[i], 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL) == ERROR_SUCCESS)
            RegCloseKey(sub);
    }
    for (i = 0; i < COUNTOF(k_values); i++)
        RegSetValueExW(key, k_values[i], 0, REG_SZ, (const BYTE *)L"x", (DWORD)sizeof(L"x"));
    RegCloseKey(key);

    if (!GetTempPathW(MAX_PATH, tmp)) return 0;
    _snwprintf(g_dir, COUNTOF(g_dir), L"%lsvmhide_selftest", tmp);
    g_dir[COUNTOF(g_dir) - 1] = 0;
    if (!CreateDirectoryW(g_dir, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
        wprintf(L"cannot create %ls (error %lu)\n", g_dir, GetLastError());
        return 0;
    }
    for (i = 0; i < COUNTOF(k_files); i++) {
        HANDLE f;

        _snwprintf(path, COUNTOF(path), L"%ls\\%ls", g_dir, k_files[i]);
        path[COUNTOF(path) - 1] = 0;
        f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        if (f == INVALID_HANDLE_VALUE) {
            wprintf(L"cannot create %ls (error %lu)\n", path, GetLastError());
            return 0;
        }
        CloseHandle(f);
    }

    /* a whole subtree, the way %ProgramFiles%\VMware is hidden */
    _snwprintf(g_tree, COUNTOF(g_tree), L"%ls\\%ls", g_dir, HIDDEN_TREE);
    g_tree[COUNTOF(g_tree) - 1] = 0;
    if (!CreateDirectoryW(g_tree, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) return 0;
    _snwprintf(path, COUNTOF(path), L"%ls\\%ls", g_tree, TREE_FILE);
    path[COUNTOF(path) - 1] = 0;
    {
        HANDLE f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);

        if (f == INVALID_HANDLE_VALUE) return 0;
        CloseHandle(f);
    }
    return 1;
}

static void remove_artifacts(void)
{
    wchar_t path[MAX_PATH * 2];
    HKEY key;
    size_t i;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SCRATCH_KEY, 0, KEY_ALL_ACCESS, &key) == ERROR_SUCCESS) {
        for (i = 0; i < COUNTOF(k_subkeys); i++) RegDeleteKeyW(key, k_subkeys[i]);
        for (i = 0; i < COUNTOF(k_values); i++) RegDeleteValueW(key, k_values[i]);
        RegCloseKey(key);
    }
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, SCRATCH_KEY);
    for (i = 0; i < COUNTOF(k_files); i++) {
        _snwprintf(path, COUNTOF(path), L"%ls\\%ls", g_dir, k_files[i]);
        path[COUNTOF(path) - 1] = 0;
        DeleteFileW(path);
    }
    if (g_tree[0]) {
        _snwprintf(path, COUNTOF(path), L"%ls\\%ls", g_tree, TREE_FILE);
        path[COUNTOF(path) - 1] = 0;
        DeleteFileW(path);
        RemoveDirectoryW(g_tree);
    }
    if (g_dir[0]) RemoveDirectoryW(g_dir);
}

/* ------------------------------------------------------------------ */
/* the run                                                            */
/* ------------------------------------------------------------------ */

static int g_cases, g_bad;

/* run one check and require it to report, or not report, a strong finding */
static void expect(const char *label, int want_strong, void (*run)(void))
{
    int before = g_strong;
    int got;

    wprintf(L"\n--- %hs ---\n", label);
    run();
    got = g_strong - before;
    g_cases++;
    if ((got > 0) != (want_strong != 0)) {
        g_bad++;
        wprintf(L"  >> FAIL: expected %hs, got %d strong finding(s)\n",
                want_strong ? "at least one strong finding" : "no strong finding", got);
    } else {
        wprintf(L"  >> ok: %d strong finding(s)\n", got);
    }
}

static void run_subkey_count(void) { check_subkey_count(SCRATCH_KEY); }
static void run_value_count(void) { check_value_count(SCRATCH_KEY); }
static void run_hive(void) { check_hive_crossview(SCRATCH_KEY); }
static void run_dirviews(void) { check_directory_views(g_dir); }

static void run_mft(void)
{
    /*
     * The hide-list entry is spelled in a different case from the file on
     * disk. The driver compares case-insensitively, so the detector has to
     * as well, or a hide list written in the wrong case silently matches
     * nothing.
     */
    static const wchar_t *names[] = { L"HIDDEN_FILE.SYS", L"Inside_Tree.SYS" };
    const wchar_t *dirs[2];

    dirs[0] = g_dir;
    dirs[1] = g_tree;       /* denied outright: only the MFT can show it exists */
    check_ntfs_crossview(dirs, COUNTOF(dirs), names, COUNTOF(names));
}

static void run_phase(const char *title, int want)
{
    wprintf(L"\n===================== %hs =====================\n", title);
    expect("registry: subkey count vs. enumeration", want, run_subkey_count);
    expect("registry: value count vs. enumeration", want, run_value_count);
    expect("registry: saved hive vs. live enumeration", want, run_hive);
    expect("file system: information class vs. FindFirstFile", want, run_dirviews);
    expect("file system: MFT vs. directory listing, and a denied subtree", want, run_mft);
}

int main(void)
{
    static const wchar_t *hidden[] = { HIDDEN_SUB, HIDDEN_VAL, HIDDEN_FILE, HIDDEN_TREE };
    size_t i;

    if (!is_elevated()) {
        wprintf(L"Run this from an elevated prompt.\n");
        return 2;
    }
    if (!enable_privilege(L"SeBackupPrivilege"))
        wprintf(L"warning: SeBackupPrivilege not held, the hive comparison will be skipped\n");

    if (!make_artifacts()) {
        remove_artifacts();
        return 2;
    }
    wprintf(L"scratch registry key : HKLM\\%ls\n", SCRATCH_KEY);
    wprintf(L"scratch directory    : %ls\n", g_dir);
    wprintf(L"hidden from the filtered view: %ls, %ls, %ls\n", HIDDEN_SUB, HIDDEN_VAL, HIDDEN_FILE);
    wprintf(L"denied subtree               : %ls\n", g_tree);

    for (i = 0; i < COUNTOF(hidden); i++) g_hidden_names[i] = hidden[i];
    g_hidden_count = COUNTOF(hidden);
    wcscpy(g_hidden_dir, g_dir);
    wcscpy(g_hidden_tree, g_tree);
    wcscpy(g_hidden_key, SCRATCH_KEY);

    /*
     * Order matters: the quiet phase runs first, so that a check which is
     * simply broken and never fires cannot be mistaken for a clean result.
     */
    g_sim = 0;
    run_phase("filter OFF: every check must stay quiet", 0);

    g_sim = 1;
    run_phase("filter ON: every check must report", 1);
    g_sim = 0;

    remove_artifacts();

    wprintf(L"\n=================================================\n");
    if (g_bad) {
        wprintf(L"%d of %d cases behaved wrongly.\n", g_bad, g_cases);
        return 1;
    }
    wprintf(L"all %d cases behaved: silent on a clean view, loud on a filtered one.\n", g_cases);
    return 0;
}

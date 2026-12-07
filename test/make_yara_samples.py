#!/usr/bin/env python3
"""Build a labelled sample corpus for vmhide_driver.yar and check the rules against it.

The samples are synthetic PE files assembled here: headers, an import
directory and a blob of strings. They contain no code, no entry point and no
relocations, so nothing in them can run and Windows will not load any of them
as a driver. They exist only to give the rules something with known labels to
fire on, the way an EICAR file does for an AV engine.

    python3 test/make_yara_samples.py                 # build, scan, report
    python3 test/make_yara_samples.py --keep          # leave the samples on disk

Exit code 0 if every sample got the verdict it is labelled with.
"""

import argparse
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

MACHINE_AMD64 = 0x8664
MACHINE_I386 = 0x014C
SUBSYSTEM_NATIVE = 1
SUBSYSTEM_GUI = 2
SUBSYSTEM_CUI = 3

SECTION_RVA = 0x1000
SECTION_RAW = 0x400
FILE_ALIGN = 0x200
SECT_ALIGN = 0x1000


def align(n, a):
    return (n + a - 1) // a * a


def build_section(imports, strings):
    """Lay out an import directory plus a string blob. Returns (bytes, import_rva, import_size)."""
    descriptors = bytearray()
    ilts = bytearray()
    hint_names = bytearray()
    dll_names = bytearray()

    n_desc = len(imports) + 1
    off_desc = 0
    off_ilt = off_desc + n_desc * 20
    # one thunk per function plus a null terminator per dll
    ilt_bytes = sum((len(funcs) + 1) * 8 for _, funcs in imports)
    off_hint = off_ilt + ilt_bytes
    hint_bytes = sum(align(2 + len(f) + 1, 2) for _, funcs in imports for f in funcs)
    off_dll = off_hint + hint_bytes

    def rva(off):
        return SECTION_RVA + off

    hint_cursor = off_hint
    dll_cursor = off_dll
    ilt_cursor = off_ilt

    for dll, funcs in imports:
        thunks = bytearray()
        for func in funcs:
            entry = struct.pack("<H", 0) + func.encode() + b"\0"
            if len(entry) % 2:
                entry += b"\0"
            thunks += struct.pack("<Q", rva(hint_cursor + len(hint_names)))
            hint_names += entry
        thunks += struct.pack("<Q", 0)

        descriptors += struct.pack(
            "<IIIII",
            rva(ilt_cursor + len(ilts)),     # OriginalFirstThunk
            0,                               # TimeDateStamp
            0,                               # ForwarderChain
            rva(dll_cursor + len(dll_names)),  # Name
            rva(ilt_cursor + len(ilts)),     # FirstThunk (same table: not loaded, so no IAT needed)
        )
        ilts += thunks
        dll_names += dll.encode() + b"\0"

    descriptors += b"\0" * 20  # null descriptor

    blob = bytearray()
    blob += descriptors
    assert len(blob) == off_ilt, (len(blob), off_ilt)
    blob += ilts
    assert len(blob) == off_hint, (len(blob), off_hint)
    blob += hint_names
    assert len(blob) == off_dll, (len(blob), off_dll)
    blob += dll_names

    while len(blob) % 16:
        blob += b"\0"
    for s in strings:
        blob += s.encode("utf-8") + b"\0"

    return bytes(blob), SECTION_RVA, len(descriptors)


def build_pe(path, machine, subsystem, imports, strings):
    section, imp_rva, imp_size = build_section(imports, strings)
    raw_size = align(len(section), FILE_ALIGN)
    size_of_image = SECTION_RVA + align(len(section), SECT_ALIGN)
    size_of_headers = SECTION_RAW
    pe32plus = machine == MACHINE_AMD64

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)

    coff = struct.pack(
        "<HHIIIHH",
        machine,
        1,                                   # NumberOfSections
        0,                                   # TimeDateStamp
        0, 0,                                # symbol table
        0xF0 if pe32plus else 0xE0,          # SizeOfOptionalHeader
        0x2022,                              # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
    )

    if pe32plus:
        opt = struct.pack(
            "<HBBIIIIIQIIHHHHHHIIIIHHQQQQII",
            0x20B, 14, 0,
            0, len(section), 0,              # SizeOfCode / InitializedData / Uninitialized
            0,                               # AddressOfEntryPoint
            SECTION_RVA,                     # BaseOfCode
            0x140000000,                     # ImageBase
            SECT_ALIGN, FILE_ALIGN,
            6, 1, 0, 0, 6, 1,                # version fields
            0,                               # Win32VersionValue
            size_of_image, size_of_headers,
            0,                               # CheckSum
            subsystem, 0x0160,               # Subsystem, DllCharacteristics
            0x100000, 0x1000, 0x100000, 0x1000,
            0,                               # LoaderFlags
            16,                              # NumberOfRvaAndSizes
        )
    else:
        opt = struct.pack(
            "<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII",
            0x10B, 14, 0,
            0, len(section), 0,
            0,
            SECTION_RVA,
            SECTION_RVA,                     # BaseOfData (PE32 only)
            0x400000,
            SECT_ALIGN, FILE_ALIGN,
            6, 1, 0, 0, 6, 1,
            0,
            size_of_image, size_of_headers,
            0,
            subsystem, 0x0160,
            0x100000, 0x1000, 0x100000, 0x1000,
            0,
            16,
        )

    dirs = bytearray(16 * 8)
    struct.pack_into("<II", dirs, 1 * 8, imp_rva, imp_size)   # import directory

    sect = struct.pack(
        "<8sIIIIIIHHI",
        b".rdata\0\0",
        len(section),                        # VirtualSize
        SECTION_RVA,
        raw_size,
        SECTION_RAW,
        0, 0, 0, 0,
        0x40000040,                          # INITIALIZED_DATA | READ
    )

    out = bytearray()
    out += dos
    out += b"PE\0\0"
    out += coff
    out += opt
    out += dirs
    out += sect
    assert len(out) <= SECTION_RAW, len(out)
    out += b"\0" * (SECTION_RAW - len(out))
    out += section
    out += b"\0" * (raw_size - len(section))

    path.write_bytes(bytes(out))
    return path


# ------------------------------------------------------------------
# string sets
# ------------------------------------------------------------------

BOTH_IMPORTS = [
    ("ntoskrnl.exe", ["CmRegisterCallbackEx", "CmUnRegisterCallback", "ExAllocatePool2"]),
    ("FLTMGR.SYS", ["FltRegisterFilter", "FltStartFiltering", "FltGetFileNameInformation"]),
]
# the same, plus the case-insensitive UNICODE_STRING helpers the spec names
BOTH_IMPORTS_RTL = [
    ("ntoskrnl.exe", ["CmRegisterCallbackEx", "CmUnRegisterCallback", "ExAllocatePool2",
                      "RtlEqualUnicodeString", "RtlPrefixUnicodeString", "RtlUpcaseUnicodeString"]),
    ("FLTMGR.SYS", ["FltRegisterFilter", "FltStartFiltering", "FltGetFileNameInformation"]),
]
REG_ONLY = [("ntoskrnl.exe", ["CmRegisterCallbackEx", "ExAllocatePool2"])]
FLT_ONLY = [
    ("ntoskrnl.exe", ["ExAllocatePool2"]),
    ("FLTMGR.SYS", ["FltRegisterFilter", "FltStartFiltering"]),
]

# the driver's full hide/spoof table
FULL_TABLE = [
    r"\REGISTRY\MACHINE\SOFTWARE\VMware, Inc.",
    r"\REGISTRY\MACHINE\SOFTWARE\WOW6432Node\VMware, Inc.",
    "vmci", "vmhgfs", "VMMEMCTL", "vmmouse", "vmrawdsk", "vmusbmouse", "vmvss",
    "vmscsi", "vmx_svga", "vmxnet", "vmx86", "VMTools",
    "vmmouse.sys", "vmhgfs.sys", "vmnet.sys", "vmusbmouse.sys", "vmx_svga.sys",
    "vmxnet.sys", "vm3dmp.sys", "vmci.sys", "vmmemctl.sys", "vmrawdsk.sys",
    "vmusb.sys", "vsock.sys", "vmGuestLib.dll", "vmGuestLibJava.dll",
    r"%ProgramFiles%\VMware", r"%ProgramFiles%\Common Files\VMware",
    "SystemBiosVersion", "VideoBiosVersion", "SystemManufacturer", "SystemProductName",
    r"Disk\Enum", r"Control\SystemInformation", r"DESCRIPTION\System",
    "VMware, Inc.", "VMware Virtual Platform", "Dell Inc.", "OptiPlex 7090",
]

# a trimmed table: few artifacts, one value name, one spoof string
SPARSE_TABLE = [
    "vmhgfs", "vmmouse", "vmGuestLib.dll",
    "SystemManufacturer",
    "Dell Inc.",
]

# two artifacts only: below the main rule's threshold
TINY_TABLE = ["vmhgfs", "vmmouse"]

# short table, no spoof value at all: only reachable with the compare helpers
RTL_SPARSE_TABLE = [
    "vmhgfs", "vmmouse", "vmrawdsk",
    "SystemManufacturer", r"Disk\Enum",
]

# a spoof value that is not one of the two the spec happened to name
LENOVO_TABLE = [
    "vmhgfs", "vmmouse", "vmGuestLib.dll",
    "SystemProductName",
    "LENOVO", "ThinkCentre M720q",
]

AV_STRINGS = [
    r"\Device\SomeAvFilter", "ScanOnOpen", "QuarantinePath", "SignatureVersion",
    "FltGetFileNameInformation", "HeuristicEngine",
]

VM_DETECT_STRINGS = [
    "VMware", "VirtualBox", "QEMU", "vmci.sys", "vmhgfs.sys",
    "SystemManufacturer", "SystemProductName", "sandbox detected",
]

# The rule's hardest negative: a driver that LOOKS for these artifacts instead
# of hiding them. Anti-cheat and some EDR products carry exactly this table.
# Nothing in the file distinguishes the two intents, so this one is expected
# to match; it is here to document where the rule stops being reliable.
VM_DETECT_THOROUGH = [
    "vmhgfs", "vmmouse", "vmrawdsk", "vmusbmouse", "vmvss", "vmscsi", "vmx_svga",
    "vmGuestLib.dll", "vmci.sys", "vm3dmp.sys",
    "SystemManufacturer", "SystemProductName", "SystemBiosVersion",
    r"Disk\Enum", "VMware Virtual Platform",
    "BlockVirtualMachine", "ReportSandbox", "AntiCheatPolicy",
]


SAMPLES = [
    # (name, machine, subsystem, imports, strings, expect_main, expect_hunt, note)
    ("tp_full_table.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, FULL_TABLE,
     True, True, "the driver as described: both hooks, full hide/spoof table"),
    ("tp_sparse_table.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, SPARSE_TABLE,
     True, True, "trimmed table: 3 artifacts, 1 value name, 1 spoof string"),
    ("tn_regfilter_only.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, REG_ONLY, FULL_TABLE,
     False, False, "registry callback but no minifilter"),
    ("tn_minifilter_only.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, FLT_ONLY, FULL_TABLE,
     False, False, "minifilter but no registry callback"),
    ("tn_usermode.exe", MACHINE_AMD64, SUBSYSTEM_CUI, BOTH_IMPORTS, FULL_TABLE,
     False, False, "same strings and imports in a user-mode binary"),
    ("tn_x86_driver.sys", MACHINE_I386, SUBSYSTEM_NATIVE, BOTH_IMPORTS, FULL_TABLE,
     False, False, "32-bit driver: out of scope, the malware is x64"),
    ("tn_two_artifacts.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, TINY_TABLE,
     False, True, "below the artifact threshold: hunting rule only"),
    ("tn_benign_av.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, AV_STRINGS,
     False, True, "legitimate-shaped AV driver: hunting rule only, by design"),
    ("tn_vm_detector.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, VM_DETECT_STRINGS,
     False, True, "driver that detects VMs instead of hiding them"),
    ("fp_vm_detector_thorough.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, VM_DETECT_THOROUGH,
     True, True, "KNOWN FALSE POSITIVE: anti-cheat-shaped driver with the same table"),
    ("tp_rtl_sparse.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS_RTL, RTL_SPARSE_TABLE,
     True, True, "short table, no spoof value: caught via the compare helpers"),
    ("tn_rtl_sparse_no_helpers.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, RTL_SPARSE_TABLE,
     False, True, "same short table without the helpers: correctly below threshold"),
    ("tp_lenovo_spoof.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS, LENOVO_TABLE,
     True, True, "spoof value is an OEM the spec did not name"),
    ("tn_benign_av_rtl.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS_RTL, AV_STRINGS,
     False, True, "compare helpers alone must not promote a benign driver"),
    ("tp_named_invis.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS,
     [r"\\Device\\invis", "invis.sys", "FltRegisterFilter"],
     False, True, "named driver with no hide table: caught by the name rule only"),
    ("tp_named_invis_full.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS,
     FULL_TABLE + [r"\\Device\\invis", "invis.sys"],
     True, True, "named driver with the full table: caught by both"),
    ("tn_invisible_word.sys", MACHINE_AMD64, SUBSYSTEM_NATIVE, BOTH_IMPORTS,
     ["invisible", "SetWindowInvisible", "invisibility"],
     False, True, "the word embedded in longer words must not match (fullword)"),
]

MAIN_RULE = "VMwareArtifactHider_KernelDriver"
NAME_RULE = "VMwareArtifactHider_KnownNames"
HUNT_RULE = "Hunt_KernelDriver_RegistryCallback_And_Minifilter"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="leave the samples in test/samples/")
    ap.add_argument("--rules", default=str(Path(__file__).resolve().parent.parent / "vmhide_driver.yar"))
    args = ap.parse_args()

    try:
        import yara
    except ImportError:
        print("yara-python is not installed:  pip install yara-python", file=sys.stderr)
        return 3

    outdir = Path(__file__).resolve().parent / "samples" if args.keep else Path(tempfile.mkdtemp())
    outdir.mkdir(parents=True, exist_ok=True)

    try:
        rules = yara.compile(filepath=args.rules)
    except yara.Error as exc:
        print("rule file does not compile: %s" % exc, file=sys.stderr)
        return 3

    # a plain text file holding the strings but no PE headers
    strings_only = outdir / "tn_strings_only.txt"
    strings_only.write_bytes("\n".join(FULL_TABLE).encode())

    cases = [(strings_only, False, False, "the hide table as plain text, no PE")]
    for name, machine, subsystem, imports, strings, main_hit, hunt_hit, note in SAMPLES:
        path = build_pe(outdir / name, machine, subsystem, imports, strings)
        cases.append((path, main_hit, hunt_hit, note))

    width = max(len(p.name) for p, _, _, _ in cases)
    print("%-*s  %-6s %-6s %-6s  %s" % (width, "sample", "main", "hunt", "name", "verdict"))
    print("-" * (width + 34))

    failures = 0
    for path, want_main, want_hunt, note in cases:
        hits = {m.rule for m in rules.match(str(path))}
        got_main = MAIN_RULE in hits
        got_hunt = HUNT_RULE in hits
        got_name = NAME_RULE in hits
        ok = got_main == want_main and got_hunt == want_hunt
        if not ok:
            failures += 1

        def cell(got, want):
            if got == want:
                return "hit " if got else "--  "
            return "HIT!" if got else "MISS"

        print("%-*s  %-6s %-6s %-6s  %s" % (
            width, path.name, cell(got_main, want_main), cell(got_hunt, want_hunt),
            "hit " if got_name else "--  ", ("ok   " if ok else "FAIL ") + note))

    print()
    if failures:
        print("%d of %d samples got the wrong verdict" % (failures, len(cases)))
    else:
        print("all %d samples got the verdict they are labelled with" % len(cases))
    if args.keep:
        print("samples left in %s" % outdir)
    else:
        shutil.rmtree(outdir, ignore_errors=True)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())

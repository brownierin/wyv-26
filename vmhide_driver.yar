import "pe"

/*
 * Static rules for an x64 Windows kernel driver that hides VMware guest
 * artifacts using a registry callback (CmRegisterCallbackEx) and a file
 * system minifilter (FltRegisterFilter).
 *
 * The driver keeps its hide/spoof rules in one data table: registry key
 * paths, service names, file names, the identity value names it intercepts,
 * and replacement OEM strings. The main rule matches that table.
 *
 * Written from a description of the driver, not from the binary. If the
 * table is encrypted or hashed in the sample, only the hunting rule fires.
 */

private rule x64_kernel_driver_reg_and_fs_filter
{
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and
        pe.machine == pe.MACHINE_AMD64 and
        pe.subsystem == pe.SUBSYSTEM_NATIVE and
        pe.imports("ntoskrnl.exe", "CmRegisterCallbackEx") and
        pe.imports("FLTMGR.SYS", "FltRegisterFilter")
}

/*
 * The hide table is matched with case-insensitive UNICODE_STRING compares,
 * so the driver pulls in the kernel's string helpers. On its own this means
 * nothing (most drivers compare strings); it is used below only to lower the
 * artifact threshold for a sample whose table is short.
 */
private rule imports_unicode_compare_helpers
{
    condition:
        pe.imports("ntoskrnl.exe", "RtlEqualUnicodeString") or
        pe.imports("ntoskrnl.exe", "RtlPrefixUnicodeString") or
        pe.imports("ntoskrnl.exe", "RtlCompareUnicodeString") or
        pe.imports("ntoskrnl.exe", "RtlUpcaseUnicodeString")
}

rule VMwareArtifactHider_KernelDriver
{
    meta:
        description = "x64 kernel driver with a registry callback and a minifilter whose data names VMware guest keys, drivers and files together with the BIOS/disk identity values it hides or rewrites, and the OEM strings it rewrites them to"
        confidence = "high"
        false_positives = "kernel drivers that detect VMs (anti-cheat, some EDR) can carry similar names; check what the driver does with them"

    strings:
        // hide list: registry keys and service names
        $art_key1  = "SOFTWARE\\VMware, Inc." ascii wide nocase
        $art_key2  = "WOW6432Node\\VMware, Inc." ascii wide nocase
        $art_svc1  = "vmhgfs" ascii wide nocase
        $art_svc2  = "vmmemctl" ascii wide nocase
        $art_svc3  = "vmmouse" ascii wide nocase
        $art_svc4  = "vmrawdsk" ascii wide nocase
        $art_svc5  = "vmusbmouse" ascii wide nocase
        $art_svc6  = "vmvss" ascii wide nocase
        $art_svc7  = "vmscsi" ascii wide nocase
        $art_svc8  = "vmx_svga" ascii wide nocase
        $art_svc9  = "vmxnet" ascii wide nocase
        $art_svc10 = "vmx86" ascii wide nocase
        $art_svc11 = "VMTools" ascii wide nocase

        // hide list: files and directory trees
        $art_file1 = "vm3dmp" ascii wide nocase
        $art_file2 = "vmnet.sys" ascii wide nocase
        $art_file3 = "vmusb.sys" ascii wide nocase
        $art_file4 = "vsock.sys" ascii wide nocase
        $art_file5 = "vmGuestLib" ascii wide nocase
        $art_file6 = "Common Files\\VMware" ascii wide nocase

        // identity values the registry callback hides or rewrites
        $val1 = "SystemBiosVersion" ascii wide nocase
        $val2 = "VideoBiosVersion" ascii wide nocase
        $val3 = "SystemManufacturer" ascii wide nocase
        $val4 = "SystemProductName" ascii wide nocase
        $val5 = "Disk\\Enum" ascii wide nocase
        $val6 = "Control\\SystemInformation" ascii wide nocase
        $val7 = "DESCRIPTION\\System" ascii wide nocase

        // the value a spoof rule matches on
        $spoof1 = "VMware Virtual Platform" ascii wide nocase

        // the value a spoof rule writes back. The table carries a
        // spoof_value field, so some benign OEM string has to be in here;
        // which one is a choice the author makes, hence the spread.
        $oem1  = "Dell Inc." ascii wide
        $oem2  = "OptiPlex" ascii wide
        $oem3  = "Latitude" ascii wide
        $oem4  = "Precision Tower" ascii wide
        $oem5  = "Hewlett-Packard" ascii wide
        $oem6  = "HP EliteDesk" ascii wide
        $oem7  = "HP ProDesk" ascii wide
        $oem8  = "LENOVO" ascii wide
        $oem9  = "ThinkPad" ascii wide
        $oem10 = "ThinkCentre" ascii wide
        $oem11 = "ASUSTeK" ascii wide
        $oem12 = "Gigabyte Technology" ascii wide
        $oem13 = "Micro-Star International" ascii wide
        $oem14 = "Supermicro" ascii wide
        $oem15 = "American Megatrends" ascii wide
        $oem16 = "Phoenix Technologies" ascii wide

    condition:
        x64_kernel_driver_reg_and_fs_filter and
        (
            (5 of ($art_*) and 2 of ($val*)) or
            (3 of ($art_*) and 1 of ($val*) and 1 of ($spoof*, $oem*)) or
            (3 of ($art_*) and 2 of ($val*) and imports_unicode_compare_helpers)
        ) and
        not for any i in (0 .. pe.number_of_signatures - 1) : (
            pe.signatures[i].subject contains "VMware"
        )
}

/*
 * Named-indicator match. A driver that registers as a minifilter carries its
 * own service and filter name as a string, so a name reported from analysis
 * is directly matchable and needs far less corroboration than the generic
 * table match above. Add names here as they are attributed.
 */
rule VMwareArtifactHider_KnownNames
{
    meta:
        description = "kernel driver registering a registry callback and a minifilter under a name attributed to VMware-artifact hiding"
        confidence = "medium"
        note = "name-based: rename the driver and this stops matching. Keep the table rule above as the backstop."

    strings:
        $n1 = "invis" ascii wide nocase fullword
        $n2 = "invis.sys" ascii wide nocase
        $n3 = "\\Device\\invis" ascii wide nocase
        $n4 = "\\DosDevices\\invis" ascii wide nocase

    condition:
        x64_kernel_driver_reg_and_fs_filter and any of ($n*)
}

rule Hunt_KernelDriver_RegistryCallback_And_Minifilter
{
    meta:
        description = "Hunting: x64 kernel driver that registers both a registry callback and a minifilter. Matches legitimate security products too; use when the sample's strings are encrypted."
        confidence = "low"

    condition:
        x64_kernel_driver_reg_and_fs_filter and
        not for any i in (0 .. pe.number_of_signatures - 1) : (
            pe.signatures[i].subject contains "Microsoft"
        )
}

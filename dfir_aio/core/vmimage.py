"""Boot a disk image as a VMware virtual machine — evidence-safe, best-effort.

Builds, from a disk image (E01/raw/…), a VMware VM that boots the suspect system:
  * a working VMDK that references a raw copy of the image (the original evidence is only read),
  * a VMDK descriptor with correct CHS geometry,
  * a .vmx matched to the detected guest OS and firmware (EFI for GPT disks, BIOS for MBR),
  * the boot disk attached on the IDE controller, because every Windows build ships the IDE/ATAPI storage
    drivers as boot-start, which avoids the usual 0x7B INACCESSIBLE_BOOT_DEVICE when a real machine's image is
    moved to a virtual controller it has no boot driver for.

This module is pure logic (no I/O beyond writing the small text files); the heavy conversion and launch live in
modules/vmboot.py. Nothing here can guarantee a given image boots — NVMe/RAID controllers, BitLocker, and Secure
Boot/TPM expectations can still stop it — so it is offered as a best-effort examination aid, not acquisition.
"""
from __future__ import annotations

import datetime as dt
import random
import re
from pathlib import Path

SECTOR = 512


def guest_os(osname: str, arch64: bool = True) -> str:
    """VMware guestOS id from a detected OS string (what we already read for Identified Device)."""
    s = (osname or "").lower()
    b = "-64" if arch64 else ""
    if "windows" in s or "microsoft" in s:
        if "11" in s or "10" in s:
            return f"windows9{b}" if "server" not in s else f"windows9srv{b}"
        if "8" in s:
            return f"windows8{b}" if "server" not in s else f"windows8srv{b}"
        if "7" in s:
            return f"windows7{b}" if "server" not in s else f"windows7srv{b}"
        if "vista" in s:
            return f"winvista{b}"
        if "xp" in s:
            return "winxppro"
        if "server 2003" in s or "2003" in s:
            return "winnetstandard"
        return f"windows9{b}"                 # unknown modern Windows
    if "mac" in s or "os x" in s or "darwin" in s:
        return "darwin20-64"
    if any(k in s for k in ("ubuntu", "debian", "linux", "centos", "fedora", "red hat", "suse", "mint")):
        if "ubuntu" in s:
            return f"ubuntu{b}"
        if "centos" in s:
            return f"centos{b}"
        if "debian" in s:
            return f"debian10{b}"
        return f"otherlinux5{b}" if b else "otherlinux5"
    return f"other{b}"


def geometry(size_bytes: int) -> dict:
    """CHS for a VMDK: 255 heads, 63 sectors/track is the standard LBA-assist geometry."""
    total = max(1, size_bytes // SECTOR)
    heads, spt = 255, 63
    cyl = max(1, total // (heads * spt))
    return {"total_sectors": total, "cylinders": cyl, "heads": heads, "sectors": spt}


def _cid() -> str:
    return "%08x" % random.randint(0, 0xFFFFFFFF)


def flat_descriptor(flat_name: str, size_bytes: int, adapter: str = "ide") -> str:
    """A monolithicFlat VMDK descriptor whose single extent is the raw copy `flat_name` (same folder)."""
    g = geometry(size_bytes)
    return (
        "# Disk DescriptorFile\n"
        "version=1\n"
        'encoding="UTF-8"\n'
        f"CID={_cid()}\n"
        "parentCID=ffffffff\n"
        'createType="monolithicFlat"\n\n'
        "# Extent description\n"
        f'RW {g["total_sectors"]} FLAT "{flat_name}" 0\n\n'
        "# The Disk Data Base\n"
        "#DDB\n\n"
        'ddb.virtualHWVersion = "19"\n'
        f'ddb.geometry.cylinders = "{g["cylinders"]}"\n'
        f'ddb.geometry.heads = "{g["heads"]}"\n'
        f'ddb.geometry.sectors = "{g["sectors"]}"\n'
        f'ddb.adapterType = "{adapter}"\n'
    )


def rawdisk_descriptor(physical_drive: str, size_bytes: int, adapter: str = "ide") -> str:
    """A VMDK that points at a mounted physical drive (e.g. \\\\.\\PhysicalDrive2) — no copy. The drive must be
    attached read-only by the examiner's mounter (FTK Imager / Arsenal / OSFMount); VMware uses it read-only via
    an independent-nonpersistent disk so nothing is written back."""
    g = geometry(size_bytes)
    return (
        "# Disk DescriptorFile\n"
        "version=1\n"
        'encoding="UTF-8"\n'
        f"CID={_cid()}\n"
        "parentCID=ffffffff\n"
        'createType="fullDevice"\n\n'
        "# Extent description\n"
        f'RW {g["total_sectors"]} FLAT "{physical_drive}" 0\n\n'
        "# The Disk Data Base\n"
        'ddb.virtualHWVersion = "19"\n'
        f'ddb.geometry.cylinders = "{g["cylinders"]}"\n'
        f'ddb.geometry.heads = "{g["heads"]}"\n'
        f'ddb.geometry.sectors = "{g["sectors"]}"\n'
        f'ddb.adapterType = "{adapter}"\n'
    )


def build_vmx(name: str, vmdk: str, guestos: str, firmware: str = "bios", mem_mb: int = 4096,
              cpus: int = 2, controller: str = "ide", persistent: bool = False) -> str:
    """A forensic .vmx: boot disk on IDE (Windows always has the boot-start IDE driver), networking off,
    and the disk independent-nonpersistent so even the working copy is left unchanged between runs."""
    mode = "independent-persistent" if persistent else "independent-nonpersistent"
    L = [
        '.encoding = "UTF-8"',
        'config.version = "8"',
        'virtualHW.version = "19"',
        f'displayName = "{name}"',
        f'guestOS = "{guestos}"',
        f'memsize = "{mem_mb}"',
        f'numvcpus = "{cpus}"',
        'cpuid.coresPerSocket = "1"',
        # firmware: EFI for GPT disks, BIOS for MBR
        f'firmware = "{firmware}"',
        'nvram = "%s.nvram"' % name,
        # forensic isolation: no network, no shared folders
        'ethernet0.present = "FALSE"',
        'usb.present = "TRUE"',
        'sound.present = "FALSE"',
        'isolation.tools.hgfs.disable = "TRUE"',
        'tools.syncTime = "FALSE"',
        'rtc.diffFromUTC = "0"',
    ]
    if controller == "sata":
        L += ['sata0.present = "TRUE"',
              'sata0:0.present = "TRUE"',
              f'sata0:0.fileName = "{vmdk}"',
              'sata0:0.deviceType = "disk"',
              f'sata0:0.mode = "{mode}"',
              'sata0:0.redo = ""']
    elif controller == "scsi":
        L += ['scsi0.present = "TRUE"',
              'scsi0.virtualDev = "lsisas1068"',
              'scsi0:0.present = "TRUE"',
              f'scsi0:0.fileName = "{vmdk}"',
              f'scsi0:0.mode = "{mode}"',
              'scsi0:0.redo = ""']
    else:  # ide (default, most compatible for booting real-machine Windows images)
        L += ['ide0:0.present = "TRUE"',
              f'ide0:0.fileName = "{vmdk}"',
              'ide0:0.deviceType = "disk"',
              f'ide0:0.mode = "{mode}"',
              'ide0:0.redo = ""']
    return "\n".join(L) + "\n"


def plan(osname: str, partition_scheme: str, size_bytes: int) -> dict:
    """Decide firmware + controller from the OS and partition layout (GPT→EFI, MBR→BIOS)."""
    gpt = "gpt" in (partition_scheme or "").lower() or "guid" in (partition_scheme or "").lower()
    if gpt:
        # UEFI/GPT (Windows 8+): VMware's EFI firmware boots from SATA, and storahci ships boot-start, so an
        # unmodified image boots without driver injection.
        firmware, controller, adapter = "efi", "sata", "lsilogic"
    else:
        # BIOS/MBR (Windows 7 and older, Linux): IDE — atapi/intelide/pciide are always boot-start.
        firmware, controller, adapter = "bios", "ide", "ide"
    return {"firmware": firmware, "controller": controller, "guestos": guest_os(osname),
            "adapter": adapter, **geometry(size_bytes)}


# Windows registry services that, when boot-start (Start=0), let an unmodified image boot on a virtual IDE/SATA
# controller. Applied to the WORKING COPY's SYSTEM hive (never the evidence) with Windows' own reg.exe, optionally,
# for images that still fail to boot on the default IDE attach.
BOOT_START_SERVICES = ["intelide", "atapi", "pciide", "msahci", "storahci", "storflt", "vmci", "LSI_SAS", "LSI_SAS2"]


def autologon_commands(software_hive: str, username: str, password: str = "", domain: str = ".") -> list:
    """reg.exe commands (run on the Windows host) to enable Windows auto-logon on a copied SOFTWARE hive,
    so the booted VM signs the user in without the password prompt. Applied to the WORKING COPY only."""
    tmp = "DFIRAIO_SW"
    wl = f"HKLM\\{tmp}\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"
    cmds = [["reg", "load", f"HKLM\\{tmp}", software_hive],
            ["reg", "add", wl, "/v", "AutoAdminLogon", "/t", "REG_SZ", "/d", "1", "/f"],
            ["reg", "add", wl, "/v", "DefaultUserName", "/t", "REG_SZ", "/d", username, "/f"],
            ["reg", "add", wl, "/v", "DefaultDomainName", "/t", "REG_SZ", "/d", domain or ".", "/f"],
            ["reg", "add", wl, "/v", "DefaultPassword", "/t", "REG_SZ", "/d", password, "/f"],
            # clear a lingering one-time-skip flag some builds set
            ["reg", "add", wl, "/v", "AutoLogonCount", "/t", "REG_DWORD", "/d", "0", "/f"],
            ["reg", "unload", f"HKLM\\{tmp}"]]
    return cmds


def reg_fix_commands(hive_path: str, win11_bypass: bool = True) -> list:
    """reg.exe commands (run on the Windows host) to enable boot-start storage drivers on a copied SYSTEM hive."""
    tmp = "DFIRAIO_SYS"
    cmds = [["reg", "load", f"HKLM\\{tmp}", hive_path]]
    for cs in ("ControlSet001", "ControlSet002"):
        for svc in BOOT_START_SERVICES:
            cmds.append(["reg", "add", f"HKLM\\{tmp}\\{cs}\\Services\\{svc}", "/v", "Start",
                         "/t", "REG_DWORD", "/d", "0", "/f"])
    cmds.append(["reg", "unload", f"HKLM\\{tmp}"])
    return cmds

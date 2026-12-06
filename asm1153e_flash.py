#!/usr/bin/env python3
"""
ASM1153E Firmware Flasher & Backup Tool (Windows)

Safely backs up and flashes ASMedia ASM1153E (ASMT-2115) USB-to-SATA bridge
firmware over SCSI pass-through (IOCTL_SCSI_PASS_THROUGH_DIRECT) while
preserving each adapter's original 128-byte device configuration header
(VID/PID, manufacturer/product strings, serial number, sleep timer, and flags).

Default mode is strictly read-only (--check). Writing requires explicit
--flash or --restore plus hardware, chip-ID, media-absence, backup, and
pre-reset 64 KB readback verification checks.
"""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

# Official 141126_A1_EE_82.bin (ATAPI ODD + UASP dual-mode firmware)
EE82_SIZE = 60902
EE82_SHA256 = "ac6de8bf18586f2aec5aa1e719172b85eeecfa3066af26ed4ccbb79779596b36"

FLASH_SIZE = 65536
CONFIG_SIZE = 128
MIN_FW_SIZE = 4096
MAX_FW_SIZE = FLASH_SIZE - CONFIG_SIZE - 4  # 2-byte len + payload + 0x3C + sum

# ASMedia silicon family encoded in XDATA 0xC8FF bits [6:4] (per ASM105xMPTool strGetChipType)
SUPPORTED_CHIP_FAMILIES: dict[int, str] = {
    0x20: "ASM1153 / ASM1153E / ASM2115 family",
}
UNSUPPORTED_CHIP_FAMILIES: dict[int, str] = {
    0x00: "ASM1051 family",
    0x10: "ASM1053 / ASM1053E family",
    0x30: "ASM1351 / ASM1352 USB 3.1 family",
    0x50: "ASM235CM USB 3.1 family",
}


def describe_chip_id(chip_id: int) -> tuple[bool, str]:
    """Decode XDATA 0xC8FF bits [6:4] family + [3:0] revision."""
    fam = chip_id & 0x70
    rev = chip_id & 0x0F
    if fam in SUPPORTED_CHIP_FAMILIES:
        return True, f"{SUPPORTED_CHIP_FAMILIES[fam]} (0x{chip_id:02X}, rev {rev})"
    if fam in UNSUPPORTED_CHIP_FAMILIES:
        return False, f"{UNSUPPORTED_CHIP_FAMILIES[fam]} (0x{chip_id:02X}, rev {rev})"
    return False, f"Unknown chip family (0x{chip_id:02X})"

# Windows Win32 & Storage IOCTL constants
GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
OPEN_EXISTING = 0x00000003

IOCTL_DISK_GET_DRIVE_GEOMETRY_EX = 0x000700A0
IOCTL_SCSI_PASS_THROUGH_DIRECT = 0x0004D014

SCSI_IOCTL_DATA_OUT = 0
SCSI_IOCTL_DATA_IN = 1
SCSI_IOCTL_DATA_UNSPECIFIED = 2


class SafetyError(RuntimeError):
    """Raised when a pre-flight, image, or device safety check fails."""


@dataclass(frozen=True)
class BridgeCandidate:
    device_id: str
    index: int
    model: str
    interface_type: str
    size: int | None
    pnp_id: str
    parent_usb_id: str


@dataclass(frozen=True)
class CdromCandidate:
    drive: str
    name: str
    pnp_id: str
    parent_usb_id: str


@dataclass(frozen=True)
class ConfigInfo:
    status: str  # "valid", "blank", or "invalid"
    serial: str
    manufacturer: str
    product: str
    vid: int
    pid: int
    revision: int
    standby_timer: int
    flags_hex: str
    marker: int
    checksum: int
    expected_checksum: int


@dataclass(frozen=True)
class FirmwareInfo:
    size: int
    sha256: str
    version_hex: str
    version_label: str
    has_atapi_odd: bool
    has_uasp: bool


@dataclass(frozen=True)
class PreflightResult:
    candidate: BridgeCandidate
    inquiry_raw: bytes
    chip_id: int
    sram_version: str
    config_info: ConfigInfo
    cur_rom: bytes
    orig_wrapped_payload: bytes


class ScsiDevice(Protocol):
    """Minimal device transport interface for hardware and mock testing."""

    def get_drive_geometry_size(self) -> int | None: ...

    def sptd(
        self,
        cdb: list[int],
        data_in: int,
        tlen: int,
        data: bytes | None = None,
        timeout: int = 30,
    ) -> tuple[bool, int, int, int, bytes, bytes]: ...


if sys.platform == "win32":
    from ctypes import wintypes

    k32 = ctypes.windll.kernel32
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL
    k32.DeviceIoControl.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    k32.DeviceIoControl.restype = wintypes.BOOL
    k32.GetLastError.argtypes = []
    k32.GetLastError.restype = wintypes.DWORD

    class SCSI_PASS_THROUGH_DIRECT(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ushort),
            ("ScsiStatus", ctypes.c_ubyte),
            ("PathId", ctypes.c_ubyte),
            ("TargetId", ctypes.c_ubyte),
            ("Lun", ctypes.c_ubyte),
            ("CdbLength", ctypes.c_ubyte),
            ("SenseInfoLength", ctypes.c_ubyte),
            ("DataIn", ctypes.c_ubyte),
            ("DataTransferLength", ctypes.c_ulong),
            ("TimeOutValue", ctypes.c_ulong),
            ("DataBuffer", ctypes.c_void_p),
            ("SenseInfoOffset", ctypes.c_ulong),
            ("Cdb", ctypes.c_ubyte * 16),
        ]

    class SPTDWB(ctypes.Structure):
        _fields_ = [
            ("sptd", SCSI_PASS_THROUGH_DIRECT),
            ("Filler", ctypes.c_ulong),
            ("SenseBuf", ctypes.c_ubyte * 32),
        ]

    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
else:
    INVALID_HANDLE_VALUE = -1


class WinScsiDevice:
    """Windows IOCTL_SCSI_PASS_THROUGH_DIRECT transport for PhysicalDriveN."""

    def __init__(self, device_path: str) -> None:
        if sys.platform != "win32":
            raise SafetyError("Live hardware access is only supported on Windows.")
        self.device_path = device_path
        self.handle = k32.CreateFileW(
            device_path,
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            0,
            None,
        )
        if self.handle == -1 or self.handle == INVALID_HANDLE_VALUE:
            err = k32.GetLastError()
            raise OSError(f"CreateFileW({device_path}) failed: WinErr={err}")

    def close(self) -> None:
        if getattr(self, "handle", None) not in (None, -1, INVALID_HANDLE_VALUE):
            k32.CloseHandle(self.handle)
            self.handle = INVALID_HANDLE_VALUE

    def __enter__(self) -> WinScsiDevice:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def get_drive_geometry_size(self) -> int | None:
        buf = ctypes.create_string_buffer(64)
        ret = ctypes.c_ulong()
        ok = k32.DeviceIoControl(
            self.handle,
            IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
            None,
            0,
            buf,
            64,
            ctypes.byref(ret),
            None,
        )
        if not ok or ret.value < 32:
            return None
        return struct.unpack_from("<Q", buf.raw, 24)[0]

    def sptd(
        self,
        cdb: list[int],
        data_in: int,
        tlen: int,
        data: bytes | None = None,
        timeout: int = 30,
    ) -> tuple[bool, int, int, int, bytes, bytes]:
        if len(cdb) > 16:
            raise ValueError(f"CDB too long: {len(cdb)}")
        buf = ctypes.create_string_buffer(
            data if data is not None else max(1, tlen), max(1, tlen)
        )
        wb = SPTDWB()
        wb.sptd.Length = ctypes.sizeof(SCSI_PASS_THROUGH_DIRECT)
        wb.sptd.CdbLength = len(cdb)
        wb.sptd.SenseInfoLength = 32
        wb.sptd.DataIn = data_in
        wb.sptd.DataTransferLength = tlen
        wb.sptd.TimeOutValue = timeout
        wb.sptd.DataBuffer = ctypes.addressof(buf) if tlen > 0 else 0
        wb.sptd.SenseInfoOffset = SPTDWB.SenseBuf.offset
        for idx, byte in enumerate(cdb):
            wb.sptd.Cdb[idx] = byte
        ret = ctypes.c_ulong()
        ok = bool(
            k32.DeviceIoControl(
                self.handle,
                IOCTL_SCSI_PASS_THROUGH_DIRECT,
                ctypes.byref(wb),
                ctypes.sizeof(wb),
                ctypes.byref(wb),
                ctypes.sizeof(wb),
                ctypes.byref(ret),
                None,
            )
        )
        err = k32.GetLastError()
        out = bytes(buf[: wb.sptd.DataTransferLength]) if tlen > 0 else b""
        return ok, err, wb.sptd.ScsiStatus, wb.sptd.DataTransferLength, out, bytes(wb.SenseBuf[:18])


def is_admin() -> bool:
    if sys.platform != "win32":
        return False
    return bool(ctypes.windll.shell32.IsUserAnAdmin())


def _decode_ff_ascii(raw: bytes) -> str:
    trimmed = raw.split(b"\xFF", 1)[0].split(b"\x00", 1)[0]
    return trimmed.decode("ascii", errors="replace").strip()


def inspect_config_header(cfg: bytes) -> ConfigInfo:
    """Parse and validate an ASMedia 128-byte SPI configuration block."""
    if len(cfg) != CONFIG_SIZE:
        raise SafetyError(f"Config header must be {CONFIG_SIZE} bytes, got {len(cfg)}.")

    expected_sum = sum(cfg[4:0x7F]) & 0xFF
    marker = cfg[0x7E]
    checksum = cfg[0x7F]
    if marker == 0x5A and checksum == expected_sum:
        status = "valid"
    elif all(b == 0xFF for b in cfg[4:128]):
        status = "blank"
    else:
        status = "invalid"

    vid, pid = struct.unpack_from("<HH", cfg, 0x74)
    rev = struct.unpack_from("<H", cfg, 0x78)[0]
    return ConfigInfo(
        status=status,
        serial=_decode_ff_ascii(cfg[0x04:0x18]),
        manufacturer=_decode_ff_ascii(cfg[0x18:0x44]),
        product=_decode_ff_ascii(cfg[0x44:0x74]),
        vid=vid,
        pid=pid,
        revision=rev,
        standby_timer=cfg[0x7C],
        flags_hex=cfg[0x7A:0x7E].hex(),
        marker=marker,
        checksum=checksum,
        expected_checksum=expected_sum,
    )


def format_version_bytes(raw6: bytes) -> str:
    if len(raw6) != 6:
        return raw6.hex()
    return f"{raw6[0]:02X}{raw6[1]:02X}{raw6[2]:02X}_{raw6[3]:02X}_{raw6[4]:02X}_{raw6[5]:02X}"


def extract_embedded_fw_version(fw: bytes) -> tuple[str, str]:
    """Extract the 6-byte version initialized to XRAM 0x07F0..0x07F5."""
    idx = fw.find(b"\x90\x07\xF0")
    if idx == -1:
        raise SafetyError("Missing XRAM 0x07F0 firmware version table (0x90 0x07 0xF0).")
    pos = idx + 3
    limit = min(len(fw), idx + 36)
    out: list[int] = []
    acc: int | None = None
    while pos < limit and len(out) < 6:
        op = fw[pos]
        if op == 0x74 and pos + 1 < limit:  # MOV A, #imm
            acc = fw[pos + 1]
            pos += 2
        elif op == 0xE4:  # CLR A
            acc = 0
            pos += 1
        elif op == 0xF0 and acc is not None:  # MOVX @DPTR, A
            out.append(acc)
            pos += 1
        elif op == 0xA3:  # INC DPTR
            pos += 1
        else:
            break
    if len(out) != 6:
        raise SafetyError(
            f"Could not decode 6 version bytes at 0x{idx:04X}; decoded {len(out)} bytes."
        )
    raw6 = bytes(out)
    return raw6.hex(), format_version_bytes(raw6)


def wrap_firmware_payload(fw: bytes) -> bytes:
    """Wrap raw 8051 code for 0xE3 flash write: <u16 len> + fw + 0x3C + sum8."""
    if not (MIN_FW_SIZE <= len(fw) <= MAX_FW_SIZE):
        raise SafetyError(
            f"Firmware size {len(fw)} outside valid range [{MIN_FW_SIZE}, {MAX_FW_SIZE}]."
        )
    return struct.pack("<H", len(fw)) + fw + bytes([0x3C, sum(fw) & 0xFF])


def validate_raw_firmware(fw: bytes, allow_custom: bool = False) -> FirmwareInfo:
    """Verify raw firmware binary structure and SHA-256."""
    if len(fw) == FLASH_SIZE:
        raise SafetyError(
            f"Input is {FLASH_SIZE} bytes (looks like a full 64 KB SPI backup, not a raw "
            "firmware .bin). Use --restore to flash a full backup."
        )

    if len(fw) >= MIN_FW_SIZE + 4:
        maybe_len = struct.unpack_from("<H", fw, 0)[0]
        if (
            maybe_len == len(fw) - 4
            and fw[-2] == 0x3C
            and fw[-1] == (sum(fw[2:-2]) & 0xFF)
            and fw[2] == 0x02
        ):
            raise SafetyError(
                "Input appears to be a pre-wrapped TempBinData payload (includes 2-byte length "
                "prefix and 0x3C checksum suffix). Pass the raw un-wrapped .bin file instead."
            )

    if not (MIN_FW_SIZE <= len(fw) <= MAX_FW_SIZE):
        raise SafetyError(
            f"Unexpected firmware length {len(fw)} bytes (expected {EE82_SIZE} bytes for "
            "141126_A1_EE_82.bin)."
        )

    sha = hashlib.sha256(fw).hexdigest()
    if not allow_custom and sha != EE82_SHA256:
        raise SafetyError(
            "Firmware SHA-256 mismatch!\n"
            f"  Got:      {sha} ({len(fw)} bytes)\n"
            f"  Expected: {EE82_SHA256} ({EE82_SIZE} bytes, 141126_A1_EE_82.bin)\n"
            "Refusing to flash unverified firmware. Pass --allow-custom-fw only if you are "
            "certain the image is an ASM1153E/2115 firmware."
        )

    if fw[0] != 0x02:
        raise SafetyError(
            f"Invalid 8051 reset vector 0x{fw[0]:02X} at offset 0 (expected 0x02 LJMP)."
        )
    if b"\x90\xC8\xFF" not in fw:
        raise SafetyError(
            "Firmware does not reference ASMedia chip-ID register 0xC8FF; "
            "likely not ASM105x/ASM1153E/ASM2115 firmware."
        )

    ver_hex, ver_label = extract_embedded_fw_version(fw)
    has_atapi = b"\x7F\xA1" in fw  # MOV R7, #0xA1 (ATAPI IDENTIFY PACKET DEVICE)
    has_uasp = b"\x04\x24\x01\x00" in fw and b"\x74\x79" in fw

    return FirmwareInfo(
        size=len(fw),
        sha256=sha,
        version_hex=ver_hex,
        version_label=ver_label,
        has_atapi_odd=has_atapi,
        has_uasp=has_uasp,
    )


def parse_full_rom_backup(rom: bytes) -> tuple[bytes, bytes, FirmwareInfo]:
    """Validate and unpack a 65,536-byte full SPI ROM dump or backup."""
    if len(rom) != FLASH_SIZE:
        raise SafetyError(f"Full ROM backup must be exactly {FLASH_SIZE} bytes, got {len(rom)}.")

    cfg_hdr = rom[:CONFIG_SIZE]
    cfg_info = inspect_config_header(cfg_hdr)
    if cfg_info.status == "invalid":
        raise SafetyError(
            f"SPI config header [0x00..0x7F] is corrupt (marker=0x{cfg_info.marker:02X}, "
            f"sum=0x{cfg_info.checksum:02X}, expected=0x{cfg_info.expected_checksum:02X})."
        )

    fw_len = struct.unpack_from("<H", rom, CONFIG_SIZE)[0]
    if not (MIN_FW_SIZE <= fw_len <= MAX_FW_SIZE):
        raise SafetyError(f"Invalid firmware length {fw_len} in SPI header at 0x0080..0x0081.")

    fw_end = CONFIG_SIZE + 2 + fw_len
    raw_fw = rom[CONFIG_SIZE + 2 : fw_end]
    marker = rom[fw_end]
    cksum = rom[fw_end + 1]
    expected_cksum = sum(raw_fw) & 0xFF
    if marker != 0x3C or cksum != expected_cksum:
        raise SafetyError(
            f"SPI firmware footer mismatch at 0x{fw_end:04X}: "
            f"marker=0x{marker:02X} sum=0x{cksum:02X} (expected 0x3C / 0x{expected_cksum:02X})."
        )

    fw_info = validate_raw_firmware(raw_fw, allow_custom=True)
    wrapped = rom[CONFIG_SIZE : fw_end + 2]
    return cfg_hdr, wrapped, fw_info


def _run_powershell_json(ps_script: str) -> list[dict[str, object]]:
    if sys.platform != "win32":
        raise SafetyError("Windows WMI enumeration is only supported on Windows.")
    raw = subprocess.check_output(
        ["powershell", "-NoProfile", "-Command", ps_script],
        text=True,
        timeout=20,
    ).strip()
    if not raw:
        return []
    parsed = json.loads(raw)
    return [parsed] if isinstance(parsed, dict) else parsed


def query_windows_disks() -> list[BridgeCandidate]:
    """Enumerate Windows PhysicalDrive entries and their parent USB device IDs."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$disks = Get-CimInstance Win32_DiskDrive; "
        "$out = foreach ($d in $disks) { "
        "  $parent = ''; "
        "  if ($d.PNPDeviceID -and $d.PNPDeviceID -notmatch '^SCSI\\\\DISK&VEN_NVME') { "
        "    $p = Get-PnpDeviceProperty -InstanceId $d.PNPDeviceID -KeyName 'DEVPKEY_Device_Parent'; "
        "    if ($p -and $p.Data) { $parent = [string]$p.Data } "
        "  }; "
        "  [PSCustomObject]@{ "
        "    DeviceID=$d.DeviceID; Index=$d.Index; Model=$d.Model; "
        "    InterfaceType=$d.InterfaceType; Size=$d.Size; "
        "    PNPDeviceID=$d.PNPDeviceID; ParentUSB=$parent "
        "  } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    return [
        BridgeCandidate(
            device_id=str(item.get("DeviceID") or ""),
            index=int(item["Index"]),  # type: ignore[arg-type]
            model=str(item.get("Model") or ""),
            interface_type=str(item.get("InterfaceType") or ""),
            size=int(item["Size"]) if item.get("Size") not in (None, "") else None,  # type: ignore[arg-type]
            pnp_id=str(item.get("PNPDeviceID") or ""),
            parent_usb_id=str(item.get("ParentUSB") or ""),
        )
        for item in _run_powershell_json(ps_script)
    ]


def query_windows_cdroms() -> list[CdromCandidate]:
    """Enumerate Windows CD/DVD/BD drives and their parent USB device IDs."""
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue'; "
        "$cds = Get-CimInstance Win32_CDROMDrive; "
        "$out = foreach ($c in $cds) { "
        "  $parent = ''; "
        "  if ($c.PNPDeviceID) { "
        "    $p = Get-PnpDeviceProperty -InstanceId $c.PNPDeviceID -KeyName 'DEVPKEY_Device_Parent'; "
        "    if ($p -and $p.Data) { $parent = [string]$p.Data } "
        "  }; "
        "  [PSCustomObject]@{ "
        "    Drive=$c.Drive; Name=$c.Name; PNPDeviceID=$c.PNPDeviceID; ParentUSB=$parent "
        "  } "
        "}; "
        "$out | ConvertTo-Json -Compress"
    )
    return [
        CdromCandidate(
            drive=str(item.get("Drive") or ""),
            name=str(item.get("Name") or ""),
            pnp_id=str(item.get("PNPDeviceID") or ""),
            parent_usb_id=str(item.get("ParentUSB") or ""),
        )
        for item in _run_powershell_json(ps_script)
    ]


def is_usb_bridge_cdrom(cd: CdromCandidate) -> bool:
    pnp = cd.pnp_id.upper()
    parent = cd.parent_usb_id.upper()
    name = cd.name.upper()
    if not (pnp.startswith("USBSTOR\\") or parent.startswith("USB\\")):
        return False
    return (
        "VID_174C" in parent
        or "VEN_ASMEDIA" in pnp
        or "ASMT" in pnp
        or "ASMEDIA" in name
        or "ASMT" in name
    )


def is_usb_bridge_candidate(cand: BridgeCandidate) -> bool:
    """Return True if the disk looks like an ASMedia USB-to-SATA bridge."""
    pnp = cand.pnp_id.upper()
    parent = cand.parent_usb_id.upper()
    model = cand.model.upper()
    if pnp.startswith("SCSI\\DISK&VEN_NVME"):
        return False
    is_usb = (
        cand.interface_type.upper() == "USB"
        or pnp.startswith("USBSTOR\\")
        or parent.startswith("USB\\")
    )
    if not is_usb:
        return False
    return (
        "VID_174C" in parent
        or "VEN_ASMEDIA" in pnp
        or "ASMT" in pnp
        or "ASMEDIA" in model
        or "ASMT" in model
    )


def validate_candidate_for_bridge_io(cand: BridgeCandidate) -> None:
    """Ensure the candidate is an ASMedia USB bridge with NO attached media."""
    pnp = cand.pnp_id.upper()
    parent = cand.parent_usb_id.upper()
    if pnp.startswith("SCSI\\DISK&VEN_NVME"):
        raise SafetyError(f"Refusing internal NVMe device {cand.device_id} ({cand.model}).")
    if not is_usb_bridge_candidate(cand):
        raise SafetyError(
            f"Refusing non-ASMedia or non-USB device {cand.device_id}: "
            f"Model={cand.model!r}, Interface={cand.interface_type!r}, "
            f"PNP={cand.pnp_id!r}, ParentUSB={cand.parent_usb_id!r}."
        )
    if cand.size is not None and cand.size > 0:
        raise SafetyError(
            f"Target {cand.device_id} reports attached storage media ({cand.size:,} bytes). "
            "Disconnect any HDD, SSD, or optical drive from the SATA adapter before continuing."
        )


def select_target_candidate(
    disks: list[BridgeCandidate],
    device_arg: str | None,
    cdrom_probe: Callable[[], list[CdromCandidate]] | None = None,
) -> BridgeCandidate:
    if device_arg:
        norm = device_arg.strip().upper()
        for disk in disks:
            if disk.device_id.upper() == norm or f"\\\\.\\PHYSICALDRIVE{disk.index}" == norm:
                validate_candidate_for_bridge_io(disk)
                return disk
        raise SafetyError(f"Specified device {device_arg!r} was not found in Win32_DiskDrive.")

    matches = [d for d in disks if is_usb_bridge_candidate(d)]
    if not matches:
        if cdrom_probe is not None:
            odd_matches = [c for c in cdrom_probe() if is_usb_bridge_cdrom(c)]
            if odd_matches:
                details = "; ".join(
                    f"{c.drive or 'CDROM'} ({c.name}, Parent={c.parent_usb_id or c.pnp_id})"
                    for c in odd_matches
                )
                raise SafetyError(
                    f"ASMedia bridge detected with an optical drive attached: {details}. "
                    "Disconnect the DVD/CD/Blu-ray drive from the SATA adapter and re-run."
                )
        raise SafetyError(
            "No ASMedia USB-to-SATA bridge found (checked VID_174C / ASMEDIA / ASMT). "
            "Ensure the adapter is plugged into USB."
        )
    if len(matches) > 1:
        desc = "\n".join(
            f"  - {m.device_id} | Model={m.model} | Size={m.size} | Parent={m.parent_usb_id}"
            for m in matches
        )
        raise SafetyError(
            f"Found {len(matches)} ASMedia bridges; pass --device \\\\.\\PhysicalDriveN explicitly:\n{desc}"
        )
    validate_candidate_for_bridge_io(matches[0])
    return matches[0]


def _check_sptd_ok(
    label: str, res: tuple[bool, int, int, int, bytes, bytes], expected_len: int | None = None
) -> bytes:
    ok, err, st, dlen, out, sense = res
    if not ok or st != 0:
        raise SafetyError(
            f"{label} failed (ok={ok}, WinErr={err}, ScsiStatus=0x{st:02X}, sense={sense.hex()}). "
            "Make sure no SATA drive is attached and the adapter supports ASMedia vendor CDBs."
        )
    if expected_len is not None and len(out) != expected_len:
        raise SafetyError(f"{label} returned {len(out)} bytes (expected {expected_len}).")
    return out


def read_xdata(dev: ScsiDevice, addr: int, length: int) -> bytes:
    if not (1 <= length <= 128):
        raise ValueError(f"XDATA read length out of range: {length}")
    cdb = [0xE4, length, 0x00, (addr >> 8) & 0xFF, addr & 0xFF, 0x00]
    return _check_sptd_ok(
        f"0xE4 read XDATA[0x{addr:04X}+{length}]",
        dev.sptd(cdb, SCSI_IOCTL_DATA_IN, length, timeout=10),
        expected_len=length,
    )


def read_flash_bank(dev: ScsiDevice, bank: int) -> bytes:
    cdb = [0xE2, bank & 0xFF, 0x00, 0x00, 0x00, 0x00]
    return _check_sptd_ok(
        f"0xE2 read SPI bank {bank}",
        dev.sptd(cdb, SCSI_IOCTL_DATA_IN, FLASH_SIZE, timeout=30),
        expected_len=FLASH_SIZE,
    )


def run_live_preflight(dev: ScsiDevice, candidate: BridgeCandidate) -> PreflightResult:
    """Execute read-only hardware, media-absence, chip-ID, and SPI checks."""
    geom_sz = dev.get_drive_geometry_size()
    if geom_sz is not None and geom_sz > 0:
        raise SafetyError(
            f"IOCTL_DISK_GET_DRIVE_GEOMETRY_EX reports {geom_sz:,} bytes on {candidate.device_id}. "
            "Unplug any attached SATA drive before flashing."
        )

    # Empty bridge returns Check Condition (Not Ready); GOOD means a medium is ready.
    tur_ok, _tur_err, tur_st, _, _, _ = dev.sptd(
        [0x00, 0, 0, 0, 0, 0], SCSI_IOCTL_DATA_UNSPECIFIED, 0, timeout=5
    )
    if tur_ok and tur_st == 0:
        raise SafetyError(
            f"TEST UNIT READY succeeded on {candidate.device_id}; media appears to be attached. "
            "Unplug any SATA drive/disc before flashing."
        )

    inq = _check_sptd_ok(
        "SCSI INQUIRY",
        dev.sptd([0x12, 0, 0, 0, 36, 0], SCSI_IOCTL_DATA_IN, 36, timeout=10),
        expected_len=36,
    )
    if (inq[0] & 0x1F) != 0x00:
        raise SafetyError(
            f"Unexpected SCSI peripheral device type 0x{inq[0] & 0x1F:02X} (expected 0x00). "
            "Ensure no optical/ATAPI or non-bridge device is currently mounted."
        )

    chip_id = read_xdata(dev, 0xC8FF, 1)[0]
    chip_ok, chip_desc = describe_chip_id(chip_id)
    if not chip_ok:
        raise SafetyError(
            f"Unsupported ASMedia silicon {chip_desc} at XDATA 0xC8FF! "
            "Supported family: 0x20..0x2F (ASM1153 / ASM1153E / ASM2115). "
            "Refusing to touch SPI flash to avoid bricking a different chipset."
        )

    sram_ver_raw = read_xdata(dev, 0x07F0, 6)
    sram_ver = format_version_bytes(sram_ver_raw)

    cfg_e0 = _check_sptd_ok(
        "0xE0 config read",
        dev.sptd([0xE0, 0x80, 0, 0, 0, 0], SCSI_IOCTL_DATA_IN, CONFIG_SIZE, timeout=10),
        expected_len=CONFIG_SIZE,
    )
    cur_rom = read_flash_bank(dev, 0)
    if cfg_e0 != cur_rom[:CONFIG_SIZE]:
        raise SafetyError(
            "Config mismatch: 0xE0(0x80) does not match SPI flash [0x00..0x7F]. "
            "Refusing to flash an inconsistent flash layout."
        )

    bank1 = read_flash_bank(dev, 1)
    if bank1 != cur_rom and not all(b == 0xFF for b in bank1):
        raise SafetyError(
            "Upper 64 KB SPI flash bank (bank 1) contains non-FF data! "
            "This tool only supports 64 KB ASM1153E SPI layouts."
        )

    cfg_info = inspect_config_header(cur_rom[:CONFIG_SIZE])
    if cfg_info.status == "invalid":
        raise SafetyError(
            f"Live SPI config header is invalid (marker=0x{cfg_info.marker:02X}, "
            f"sum=0x{cfg_info.checksum:02X}, expected=0x{cfg_info.expected_checksum:02X})."
        )

    _, orig_wrapped, _ = parse_full_rom_backup(cur_rom)

    return PreflightResult(
        candidate=candidate,
        inquiry_raw=inq,
        chip_id=chip_id,
        sram_version=sram_ver,
        config_info=cfg_info,
        cur_rom=cur_rom,
        orig_wrapped_payload=orig_wrapped,
    )


def _read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def _write_verified_file(path: str, data: bytes) -> None:
    parent_dir = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent_dir, exist_ok=True)
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if _read_bytes(path) != data:
        raise SafetyError(f"Backup read-back verification failed for {path}!")


def save_verified_backup(rom: bytes, backup_dir: str, serial: str) -> str:
    os.makedirs(backup_dir, exist_ok=True)
    safe_sn = re.sub(r"[^A-Za-z0-9_-]", "_", serial or "noserial")
    stamp = time.strftime("%Y%m%d_%H%M%S")
    path = os.path.join(backup_dir, f"asm1153e_backup_{safe_sn}_{stamp}.bin")
    suffix = 1
    while os.path.exists(path):
        path = os.path.join(backup_dir, f"asm1153e_backup_{safe_sn}_{stamp}_{suffix}.bin")
        suffix += 1
    _write_verified_file(path, rom)
    return path


def write_and_verify(
    dev: ScsiDevice, cfg_hdr: bytes, fw_payload: bytes, label: str
) -> bytes:
    """Erase SPI flash with 128B config (0xE1), write payload (0xE3), verify 64 KB (0xE2)."""
    if len(cfg_hdr) != CONFIG_SIZE:
        raise ValueError(f"cfg_hdr must be {CONFIG_SIZE} bytes")
    expected_pad = FLASH_SIZE - CONFIG_SIZE - len(fw_payload)
    if expected_pad < 0:
        raise SafetyError("Payload exceeds 64 KB SPI capacity.")
    expected_full = cfg_hdr + fw_payload + (b"\xFF" * expected_pad)

    print(f"[1/4] Erasing SPI blocks & writing 128-byte config via 0xE1 ({label})...")
    _check_sptd_ok(
        "0xE1 erase/write config",
        dev.sptd([0xE1, 0x00, 0, 0, 0, 0], SCSI_IOCTL_DATA_OUT, CONFIG_SIZE, data=cfg_hdr, timeout=30),
    )
    time.sleep(0.5)

    print(f"[2/4] Writing {len(fw_payload):,}-byte wrapped firmware payload via 0xE3...")
    _check_sptd_ok(
        "0xE3 write firmware",
        dev.sptd(
            [0xE3, 0x00, 0, 0, 0, 0],
            SCSI_IOCTL_DATA_OUT,
            len(fw_payload),
            data=fw_payload,
            timeout=30,
        ),
    )
    time.sleep(0.5)

    print("[3/4] Reading back full 65,536-byte SPI flash via 0xE2 before reset...")
    readback = b""
    last_err: Exception | None = None
    for attempt in range(1, 4):
        try:
            readback = read_flash_bank(dev, 0)
            if readback == expected_full:
                sha = hashlib.sha256(readback).hexdigest()
                print(f"      Full 65,536-byte verify PASSED (attempt {attempt}/3)! sha256={sha}")
                return readback
            last_err = SafetyError("SPI read-back contents do not match written image.")
        except Exception as exc:
            last_err = exc
        time.sleep(0.5)

    diff_idx = next(
        (i for i in range(min(len(readback), len(expected_full))) if readback[i] != expected_full[i]),
        -1,
    )
    raise SafetyError(
        f"Pre-reset 64 KB verification failed (first_diff=0x{diff_idx:04X}): {last_err}"
    )


def print_preflight_summary(pre: PreflightResult) -> None:
    cfg = pre.config_info
    _, _, live_rom_fw = parse_full_rom_backup(pre.cur_rom)
    print("\n=== ASMedia Bridge Pre-Flight Report ===")
    print(f"  Device:         {pre.candidate.device_id} ({pre.candidate.model})")
    print(f"  Parent USB ID:  {pre.candidate.parent_usb_id or pre.candidate.pnp_id}")
    print(f"  INQUIRY:        {pre.inquiry_raw[8:36]!r}")
    _, chip_desc = describe_chip_id(pre.chip_id)
    print(f"  Silicon ID:     {chip_desc}")
    print(f"  Running SRAM:   {pre.sram_version}")
    print(
        f"  Flash FW:       {live_rom_fw.version_label} "
        f"(ODD/DVD={'YES' if live_rom_fw.has_atapi_odd else 'NO'}, "
        f"UASP={'YES' if live_rom_fw.has_uasp else 'NO'})"
    )
    print(
        f"  Config [0..7F]: status={cfg.status} | VID:PID={cfg.vid:04X}:{cfg.pid:04X} "
        f"Rev={cfg.revision:04X} Sleep=0x{cfg.standby_timer:02X}"
    )
    print(f"  Strings:        Mfg={cfg.manufacturer!r} Prod={cfg.product!r} SN={cfg.serial!r}")
    print(f"  Live SPI SHA:   {hashlib.sha256(pre.cur_rom).hexdigest()}")


def confirm_write_or_abort(prompt_text: str, auto_yes: bool) -> None:
    if auto_yes:
        return
    if not sys.stdin.isatty():
        raise SafetyError(
            "Non-interactive terminal detected without --yes. Pass --yes to confirm flashing."
        )
    reply = input(f"\n{prompt_text}\nType FLASH to proceed: ").strip()
    if reply != "FLASH":
        raise SafetyError("Aborted by user (did not type FLASH).")


def build_arg_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Safe ASMedia ASM1153E SPI backup and firmware flasher (Windows).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--check",
        action="store_true",
        help="Read-only preflight check (default when no write action is given).",
    )
    mode.add_argument(
        "--backup",
        metavar="OUT_BIN",
        help="Read-only backup of the live 65,536-byte SPI flash to OUT_BIN.",
    )
    mode.add_argument(
        "--flash",
        metavar="FW_BIN",
        help="Flash raw 8051 firmware (141126_A1_EE_82.bin) while keeping device config.",
    )
    mode.add_argument(
        "--restore",
        metavar="BACKUP_BIN",
        help="Restore a previously saved 65,536-byte full SPI backup.",
    )
    ap.add_argument(
        "--verify-fw",
        metavar="FW_BIN",
        help="Offline check only: validate a .bin file without touching USB hardware.",
    )
    ap.add_argument("--device", help=r"Explicit target device (e.g. \\.\PhysicalDrive2).")
    ap.add_argument(
        "--backup-dir",
        default="backups",
        help="Directory for mandatory automatic pre-flash backups (default: ./backups).",
    )
    ap.add_argument(
        "--allow-custom-fw",
        action="store_true",
        help="Allow flashing a firmware whose SHA-256 differs from 141126_A1_EE_82.bin.",
    )
    ap.add_argument(
        "--force-different-config",
        action="store_true",
        help="Allow --restore when the backup's 128-byte config differs from the live adapter.",
    )
    ap.add_argument(
        "--yes",
        action="store_true",
        help="Skip interactive FLASH confirmation prompt.",
    )
    ap.add_argument(
        "--no-post-check",
        action="store_true",
        help="Skip waiting 4s for USB re-enumeration verification after 0xE8 reset.",
    )
    return ap


def main(argv: list[str] | None = None) -> int:
    ap = build_arg_parser()
    args = ap.parse_args(argv)

    # Offline firmware verification works anywhere without Admin or hardware.
    if args.verify_fw:
        raw_fw = _read_bytes(args.verify_fw)
        info = validate_raw_firmware(raw_fw, allow_custom=args.allow_custom_fw)
        print(f"Firmware OK: {args.verify_fw}")
        print(f"  Size:    {info.size} bytes")
        print(f"  SHA-256: {info.sha256}")
        print(f"  Version: {info.version_label} ({info.version_hex})")
        print(f"  ODD/DVD: {'YES' if info.has_atapi_odd else 'NO'}")
        print(f"  UASP:    {'YES' if info.has_uasp else 'NO'}")
        return 0

    if sys.platform != "win32":
        print("Error: Live USB/SCSI bridge flashing is only implemented for Windows.", file=sys.stderr)
        return 2

    if not is_admin():
        print(
            "Error: Administrator privileges are required to open \\\\.\\PhysicalDriveN.\n"
            "Run this script from an elevated Administrator PowerShell or Command Prompt.",
            file=sys.stderr,
        )
        return 2

    # Pre-validate input images BEFORE touching hardware.
    target_cfg_override: bytes | None = None
    target_payload: bytes | None = None
    target_label = ""
    target_info: FirmwareInfo | None = None

    if args.flash:
        raw_fw = _read_bytes(args.flash)
        target_info = validate_raw_firmware(raw_fw, allow_custom=args.allow_custom_fw)
        if not target_info.has_atapi_odd or not target_info.has_uasp:
            print(
                f"WARNING: Selected firmware ({target_info.version_label}) has "
                f"ODD={target_info.has_atapi_odd}, UASP={target_info.has_uasp}."
            )
        target_payload = wrap_firmware_payload(raw_fw)
        target_label = f"flash {target_info.version_label}"
    elif args.restore:
        bak = _read_bytes(args.restore)
        target_cfg_override, target_payload, target_info = parse_full_rom_backup(bak)
        target_label = f"restore {target_info.version_label}"

    disks = query_windows_disks()
    cand = select_target_candidate(disks, args.device, cdrom_probe=query_windows_cdroms)

    with WinScsiDevice(cand.device_id) as dev:
        pre = run_live_preflight(dev, cand)
        print_preflight_summary(pre)

        if args.backup:
            if os.path.exists(args.backup):
                raise SafetyError(f"Refusing to overwrite existing backup file: {args.backup}")
            _write_verified_file(args.backup, pre.cur_rom)
            print(f"\nSaved verified 65,536-byte backup to: {args.backup}")
            return 0

        if not args.flash and not args.restore:
            print("\nRead-only check complete. No flash writes were performed.")
            return 0

        assert target_payload is not None and target_info is not None
        write_cfg = pre.cur_rom[:CONFIG_SIZE]
        if target_cfg_override is not None:
            if target_cfg_override != write_cfg and not args.force_different_config:
                raise SafetyError(
                    "Backup's 128-byte config header differs from the connected adapter's live "
                    "config! Pass --force-different-config only if this backup truly belongs "
                    "to this exact board."
                )
            write_cfg = target_cfg_override

        auto_backup = save_verified_backup(pre.cur_rom, args.backup_dir, pre.config_info.serial)
        print(f"\nSaved mandatory pre-flash backup: {auto_backup}")
        print(f"Target image:   {target_info.version_label} ({target_info.size} B)")
        print(f"Target SHA-256: {target_info.sha256}")

        confirm_write_or_abort(
            f"Ready to flash {cand.device_id} ({pre.config_info.product or cand.model}, "
            f"SN={pre.config_info.serial or 'none'}) while keeping its 128-byte config.",
            auto_yes=args.yes,
        )

        try:
            written_rom = write_and_verify(dev, write_cfg, target_payload, target_label)
        except Exception as exc:
            print(f"\nERROR before reset: {exc}", file=sys.stderr)
            print(
                "Attempting emergency pre-reset rollback of original firmware while old code is still live in SRAM...",
                file=sys.stderr,
            )
            write_and_verify(dev, pre.cur_rom[:CONFIG_SIZE], pre.orig_wrapped_payload, "emergency-rollback")
            print("Emergency rollback succeeded and passed 65,536-byte verification.", file=sys.stderr)
            raise

        print("[4/4] Sending MCU/USB soft reset 0xE8 (CPURST)...")
        time.sleep(0.5)
        ok, err, st, _, _, sense = dev.sptd(
            [0xE8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], SCSI_IOCTL_DATA_IN, 0, timeout=5
        )
        print(f"      0xE8 -> ok={ok} err={err} st={st} sense={sense.hex()}")

    if args.no_post_check:
        return 0

    print("\nWaiting 4 seconds for USB re-enumeration...")
    time.sleep(4.0)
    try:
        disks2 = query_windows_disks()
        cand2 = select_target_candidate(disks2, args.device or cand.device_id)
        with WinScsiDevice(cand2.device_id) as dev2:
            post_rom = read_flash_bank(dev2, 0)
            post_sram = format_version_bytes(read_xdata(dev2, 0x07F0, 6))
            if post_rom != written_rom:
                raise SafetyError("Post-reset 0xE2 ROM contents do not match written image!")
            print(
                f"Post-reset verification PASSED! "
                f"Live SRAM FW={post_sram} | SHA-256={hashlib.sha256(post_rom).hexdigest()}"
            )
    except Exception as exc:
        print(f"Post-reset check note (replug USB cable if host did not re-enumerate): {exc}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except SafetyError as exc:
        print(f"\nSAFETY STOP: {exc}", file=sys.stderr)
        raise SystemExit(1)

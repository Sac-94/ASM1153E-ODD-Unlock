# ASMedia ASM1153E Optical Drive (ODD) + UASP Firmware Flasher

A Windows Python CLI tool to safely unlock **ATAPI / optical drive (CD/DVD/Blu-ray)** support on **ASMedia ASM1153E** (`ASMT-2115` / `VID_174C&PID_55AA`) USB-to-SATA bridge adapters using ASMedia's `141126_A1_EE_82.bin` dual-mode firmware—**without** bundling proprietary binaries and **without** overwriting your adapter's factory VID/PID, serial number, USB strings, or power/LED config.

> [!CAUTION]
> Flashing SPI firmware always carries risk. Keep the automatic 64 KB backup file safe, unplug all SATA drives before flashing, and never interrupt USB power while flashing is in progress.

---

## Why `141126_A1_EE_82.bin`?

Many ASM1153E SATA-to-USB adapters ship with factory firmware (such as `140509_A1_82`) that disables ATAPI packet commands, so DVD/CD/Blu-ray drives never spin up or enumerate properly even when externally powered.

`141126_A1_EE_82.bin` supports both:
* **Optical drives (ATAPI/ODD):** Automatically detects ATAPI `IDENTIFY PACKET DEVICE` (`0xA1`) / `PACKET` (`0xA0`) and falls back to Bulk-Only Transport (`USBSTOR`) when an optical drive is attached.
* **HDDs and SSDs:** Keeps **UASP (`UASPStor`)** enabled over USB 3.0 SuperSpeed.

*(Even newer 2022 ASM1153E builds on Station-Drivers split these: `220901_A1_00_00.bin` drops ATAPI/DVD support, while `220901_20_00_00.bin` keeps DVD support but removes UASP.)*

---

## Hardware Requirements & Compatibility

### 1. Power requirement for 5.25" DVD drives (Read First!)
Flashing firmware unlocks the **ATAPI protocol** in the bridge chip—it does **not** create 12V power:
* **Desktop 5.25" optical drives / 3.5" HDDs** require an adapter with an external **12V DC power supply** (purely USB bus-powered 5V cables will not spin them up).
* **Slimline laptop optical drives** (5V) work with slimline SATA-to-USB adapters on 5V.

### 2. Chipset scope
* **Supported:** ASMedia **ASM1153 / ASM1153E / ASM2115** (silicon family `0x20..0x2F` at XDATA `0xC8FF`, e.g. `0x23` on ASM1153E; often appears in Windows as `asmedia ASMT1153e`, `ASMT 2115`, or `VID_174C&PID_55AA`).
* **NOT supported:** `ASM1051` (`0x0_`), `ASM1053` (`0x1_`), `ASM1351`/`ASM1352` (`0x3_`), `ASM235CM` (`0x5_`), JMicron (`JMS578`/`JMS583`), Realtek, or VIA bridges. The preflight check automatically aborts if `0xC8FF` is outside `0x20..0x2F`.

---

## Built-in Failsafes

This repository contains **no proprietary ASMedia `.bin` or `.exe` files** and is read-only by default:

1. **USB-only & media-absence lockout:** Refuses internal NVMe/SATA disks and refuses to flash if any HDD/SSD/disc is attached (`Win32_DiskDrive.Size`, `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, and SCSI `TEST UNIT READY`).
2. **Silicon chip-ID check (`0xE4`):** Queries XDATA `0xC8FF` directly from the live bridge and aborts unless bits `[6:4]` match ASMedia's ASM1153/ASM1153E/ASM2115 family (`0x20..0x2F`).
3. **Cross-check & 64 KB layout verification (`0xE0` + `0xE2`):** Confirms `0xE0` config read matches `0xE2` flash bytes `0x00..0x7F` and verifies SPI flash bank 1 wraps or is `0xFF` (refuses 128 KB flash boards holding extra data).
4. **Device config preservation:** Reads your adapter's own 128-byte config block (`0x0000..0x007F`), validates its `0x5A` marker + checksum (or blank all-`0xFF` block), and preserves your exact VID/PID, strings, serial number, sleep timer, and LED flags.
5. **Firmware SHA-256 verification:** Verifies the input `.bin` against the known SHA-256 of `141126_A1_EE_82.bin`, rejects 64 KB full dumps or pre-wrapped payloads passed to `--flash`, and checks 8051 vectors/`0xC8FF`/`0x07F0`.
6. **Mandatory verified backup:** Saves and re-reads a timestamped 65,536-byte backup on disk *before* erasing flash.
7. **Pre-reset 64 KB verification + automatic emergency rollback:** Reads back all 65,536 bytes via `0xE2` before sending `0xE8` (`CPURST`). Because the running firmware stays active in SRAM until `0xE8`, any write/verify failure triggers an automatic emergency restore of your original firmware before reset.

---

## Where to Get the Firmware (User-Supplied)

Proprietary ASMedia files are not hosted in this repository.

1. Visit **Station-Drivers** (`https://www.station-drivers.com/`) and search for `141126_A1_EE_82` under **Asmedia → ASM-10xx/11xx/21xx/22xx (ASMT-xxxx) Sata/USB 3.x controllers** (ASM2115 / ASM1153).
2. Extract **`141126_A1_EE_82.bin`** (`60,902` bytes) from the `Software/` folder.
3. Verify the checksum offline before touching hardware:

```powershell
python asm1153e_flash.py --verify-fw path\to\141126_A1_EE_82.bin
```

Expected SHA-256:
```text
ac6de8bf18586f2aec5aa1e719172b85eeecfa3066af26ed4ccbb79779596b36
```

---

## Usage (Windows, Python 3 Standard Library Only)

1. **Unplug any HDD, SSD, or DVD drive** from the SATA side of the adapter, then plug only the adapter into USB.
2. Open **PowerShell** or **Command Prompt as Administrator**.
3. Run a **read-only check** first:

```powershell
python asm1153e_flash.py --check
```

4. Optionally save an explicit backup:

```powershell
python asm1153e_flash.py --backup my_adapter_backup.bin
```

5. Flash `141126_A1_EE_82.bin` (you will be prompted to type `FLASH`, and an automatic backup is saved to `./backups/` first):

```powershell
python asm1153e_flash.py --flash path\to\141126_A1_EE_82.bin
```

6. If Windows does not auto-re-enumerate after the `0xE8` soft reset, unplug and replug the USB cable once.

### Restoring your original firmware

```powershell
python asm1153e_flash.py --restore backups\asm1153e_backup_<serial>_<timestamp>.bin
```

---

## Known Notes
* **Connecting two identical adapters at once:** `141126_A1_EE_82.bin` contains a shared SCSI VPD page `0x83` EUI-64 identifier (`5000000000000001`). Single-adapter setups are unaffected; Windows only logs a disk signature collision if two adapters with identical firmware are connected simultaneously.
* **Recovery if power is lost mid-write:** If USB power fails between erase (`0xE1`) and verified completion, the bridge may no longer enumerate over USB and will require an external SOIC-8 SPI programmer (e.g., CH341A clip) to flash your saved 65,536-byte backup `.bin` directly onto the SPI chip.

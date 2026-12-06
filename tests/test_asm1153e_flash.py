import hashlib
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import asm1153e_flash as fl


def make_config(
    serial: str = "123456789116",
    mfg: str = "asmedia",
    prod: str = "ASMT1153e",
    vid: int = 0x174C,
    pid: int = 0x55AA,
    rev: int = 0x0100,
    standby: int = 0x02,
    blank: bool = False,
) -> bytes:
    buf = bytearray([0xFF] * fl.CONFIG_SIZE)
    buf[0:4] = bytes.fromhex("004010ff")
    if blank:
        return bytes(buf)

    sn_b = serial.encode("ascii")[:20]
    mfg_b = mfg.encode("ascii")[:44]
    prod_b = prod.encode("ascii")[:48]
    buf[0x04 : 0x04 + len(sn_b)] = sn_b
    buf[0x18 : 0x18 + len(mfg_b)] = mfg_b
    buf[0x44 : 0x44 + len(prod_b)] = prod_b
    struct.pack_into("<HHH", buf, 0x74, vid, pid, rev)
    buf[0x7C] = standby
    buf[0x7E] = 0x5A
    buf[0x7F] = sum(buf[4:0x7F]) & 0xFF
    return bytes(buf)


def make_synthetic_fw(
    size: int = 8192,
    ver: bytes = b"\x14\x11\x26\xA1\xEE\x82",
    include_c8ff: bool = True,
    include_odd: bool = True,
    include_uasp: bool = True,
) -> bytes:
    buf = bytearray([0x00] * size)
    buf[0:3] = b"\x02\x10\x00"  # LJMP 0x1000
    p = 0x100
    # XRAM 0x07F0 version initializer
    buf[p : p + 3] = b"\x90\x07\xF0"
    p += 3
    for i, b in enumerate(ver):
        if b == 0:
            buf[p : p + 2] = b"\xE4\xF0"
            p += 2
        else:
            buf[p : p + 3] = bytes([0x74, b, 0xF0])
            p += 3
        if i < 5:
            buf[p] = 0xA3
            p += 1
    if include_c8ff:
        buf[p : p + 4] = b"\x90\xC8\xFF\xE0"
        p += 4
    if include_odd:
        buf[p : p + 2] = b"\x7F\xA1"
        p += 2
    if include_uasp:
        buf[p : p + 6] = b"\x74\x79\x04\x24\x01\x00"
    return bytes(buf)


def make_full_rom(cfg: bytes, fw: bytes) -> bytes:
    wrapped = fl.wrap_firmware_payload(fw)
    pad = fl.FLASH_SIZE - len(cfg) - len(wrapped)
    return cfg + wrapped + (b"\xFF" * pad)


class FakeBridgeDevice:
    """In-memory mock ASM1153E SPI flash + SCSI bridge for safe tests."""

    def __init__(
        self,
        rom: bytes,
        chip_id: int = 0x20,
        sram_ver: bytes = b"\x14\x05\x09\xA1\x82\x00",
        geom_size: int | None = None,
        tur_ready: bool = False,
        inquiry_devtype: int = 0x00,
        e0_override: bytes | None = None,
        bank1_override: bytes | None = None,
        corrupt_next_e2: bool = False,
    ) -> None:
        self.flash = bytearray(rom)
        self.pending_flash = bytearray(rom)
        self.chip_id = chip_id
        self.sram_ver = sram_ver
        self.geom_size = geom_size
        self.tur_ready = tur_ready
        self.inquiry_devtype = inquiry_devtype
        self.e0_override = e0_override
        self.bank1_override = bank1_override
        self.corrupt_next_e2 = corrupt_next_e2
        self.reset_called = False
        self.commands_seen: list[int] = []

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return None

    def get_drive_geometry_size(self) -> int | None:
        return self.geom_size

    def sptd(
        self,
        cdb: list[int],
        data_in: int,
        tlen: int,
        data: bytes | None = None,
        timeout: int = 30,
    ) -> tuple[bool, int, int, int, bytes, bytes]:
        op = cdb[0]
        self.commands_seen.append(op)

        if op == 0x00:  # TEST UNIT READY
            if self.tur_ready:
                return True, 0, 0x00, 0, b"", bytes(18)
            return True, 0, 0x02, 0, b"", b"\x70\x00\x02" + bytes(15)

        if op == 0x12:  # INQUIRY
            inq = bytearray([self.inquiry_devtype, 0x80, 0x06, 0x02] + [0] * 32)
            inq[8:36] = b"asmedia ASMT1153e       0   "
            return True, 0, 0x00, 36, bytes(inq), bytes(18)

        if op == 0xE4:  # Read XDATA
            length = cdb[1]
            addr = (cdb[3] << 8) | cdb[4]
            if addr == 0xC8FF:
                out = bytes([self.chip_id])[:length]
            elif addr == 0x07F0:
                out = self.sram_ver[:length]
            else:
                out = bytes(length)
            return True, 0, 0x00, len(out), out, bytes(18)

        if op == 0xE0:  # Read config
            out = self.e0_override if self.e0_override is not None else bytes(self.pending_flash[:128])
            return True, 0, 0x00, len(out), out, bytes(18)

        if op == 0xE2:  # Read flash bank
            bank = cdb[1]
            if bank == 1:
                out = self.bank1_override if self.bank1_override is not None else bytes(self.pending_flash)
                return True, 0, 0x00, len(out), out, bytes(18)
            out = bytearray(self.pending_flash)
            if self.corrupt_next_e2:
                self.corrupt_next_e2 = False
                out[0x1234] ^= 0xFF
            return True, 0, 0x00, len(out), bytes(out), bytes(18)

        if op == 0xE1:  # Erase & write 128B config
            assert data is not None and len(data) == 128
            self.pending_flash[:] = b"\xFF" * fl.FLASH_SIZE
            self.pending_flash[:128] = data
            return True, 0, 0x00, 128, b"", bytes(18)

        if op == 0xE3:  # Write firmware payload at 0x0080
            assert data is not None
            self.pending_flash[128 : 128 + len(data)] = data
            return True, 0, 0x00, len(data), b"", bytes(18)

        if op == 0xE8:  # CPU reset activates newly flashed ROM
            self.reset_called = True
            self.flash[:] = self.pending_flash
            _, _, fw_info = fl.parse_full_rom_backup(bytes(self.flash))
            self.sram_ver = bytes.fromhex(fw_info.version_hex)
            return True, 0, 0x00, 0, b"", bytes(18)

        return False, 1, 0x02, 0, b"", bytes(18)


class ConfigAndFirmwareTests(unittest.TestCase):
    def test_config_validation_modes(self) -> None:
        cfg_ok = make_config(mfg="Ugreen", prod="Ugreen Storage Device")
        info = fl.inspect_config_header(cfg_ok)
        self.assertEqual(info.status, "valid")
        self.assertEqual(info.manufacturer, "Ugreen")
        self.assertEqual(info.product, "Ugreen Storage Device")

        cfg_blank = make_config(blank=True)
        self.assertEqual(fl.inspect_config_header(cfg_blank).status, "blank")

        bad = bytearray(cfg_ok)
        bad[0x7F] ^= 0x01
        self.assertEqual(fl.inspect_config_header(bytes(bad)).status, "invalid")

    def test_validate_raw_firmware_guards(self) -> None:
        fw = make_synthetic_fw(size=8192, ver=b"\x22\x09\x01\xA1\x00\x00", include_odd=False)
        with self.assertRaises(fl.SafetyError):
            fl.validate_raw_firmware(fw, allow_custom=False)  # SHA mismatch

        info = fl.validate_raw_firmware(fw, allow_custom=True)
        self.assertEqual(info.version_label, "220901_A1_00_00")
        self.assertFalse(info.has_atapi_odd)
        self.assertTrue(info.has_uasp)

        # Reject 64 KB full dump passed to --flash
        full_rom = make_full_rom(make_config(), fw)
        with self.assertRaisesRegex(fl.SafetyError, "full 64 KB SPI backup"):
            fl.validate_raw_firmware(full_rom, allow_custom=True)

        # Reject pre-wrapped TempBinData payload passed to --flash
        wrapped = fl.wrap_firmware_payload(fw)
        with self.assertRaisesRegex(fl.SafetyError, "pre-wrapped"):
            fl.validate_raw_firmware(wrapped, allow_custom=True)

        # Reject missing 0xC8FF reference
        no_cid = make_synthetic_fw(include_c8ff=False)
        with self.assertRaisesRegex(fl.SafetyError, "0xC8FF"):
            fl.validate_raw_firmware(no_cid, allow_custom=True)

        # Reject bad reset vector
        bad_vec = b"\x00" + fw[1:]
        with self.assertRaisesRegex(fl.SafetyError, "reset vector"):
            fl.validate_raw_firmware(bad_vec, allow_custom=True)

    def test_parse_full_rom_backup_arbitrary_length(self) -> None:
        cfg = make_config(serial="ABC999", prod="Custom Bridge")
        fw = make_synthetic_fw(size=10240, ver=b"\x14\x05\x09\xA1\x82\x00")
        rom = make_full_rom(cfg, fw)
        parsed_cfg, parsed_wrapped, info = fl.parse_full_rom_backup(rom)
        self.assertEqual(parsed_cfg, cfg)
        self.assertEqual(len(parsed_wrapped), 10244)
        self.assertEqual(info.version_label, "140509_A1_82_00")


class DeviceAndPreflightSafetyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.nvme = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE0", 0, "Micron NVMe", "SCSI", 512_000_000_000,
            r"SCSI\DISK&VEN_NVME&PROD_MICRON\123", r"PCI\VEN_1234",
        )
        self.sandisk = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE3", 3, "SanDisk Cruzer", "USB", 32_000_000_000,
            r"USBSTOR\DISK&VEN_SANDISK&PROD_CRUZER\001", r"USB\VID_0781&PID_5567\001",
        )
        self.ugreen_empty = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "Ugreen Storage Device", "USB", None,
            r"USBSTOR\DISK&VEN_UGREEN&PROD_STORAGE\999", r"USB\VID_174C&PID_55AA\999",
        )
        self.bridge_with_hdd = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "asmedia ASMT1153e", "USB", 320_072_933_376,
            r"USBSTOR\DISK&VEN_ASMEDIA&PROD_ASMT1153E\123", r"USB\VID_174C&PID_55AA\123",
        )

    def test_discovery_filters(self) -> None:
        chosen = fl.select_target_candidate([self.nvme, self.sandisk, self.ugreen_empty], None)
        self.assertEqual(chosen.device_id, r"\\.\PHYSICALDRIVE2")

        with self.assertRaisesRegex(fl.SafetyError, "NVMe"):
            fl.select_target_candidate([self.nvme, self.ugreen_empty], r"\\.\PHYSICALDRIVE0")

        with self.assertRaisesRegex(fl.SafetyError, "non-ASMedia"):
            fl.select_target_candidate([self.nvme, self.sandisk], r"\\.\PHYSICALDRIVE3")

        with self.assertRaisesRegex(fl.SafetyError, "attached storage media"):
            fl.select_target_candidate([self.nvme, self.bridge_with_hdd], None)

        uasp_bridge_with_hdd = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "asmedia ASMT1153e SCSI Disk Device", "SCSI", 320_070_320_640,
            r"SCSI\DISK&VEN_ASMEDIA&PROD_ASMT1153E\7&2BF969B0&0&000000",
            r"USB\VID_174C&PID_55AA\MSFT30123456789116",
        )
        with self.assertRaisesRegex(fl.SafetyError, "attached storage media"):
            fl.select_target_candidate([self.nvme, uasp_bridge_with_hdd], None)
        with self.assertRaisesRegex(fl.SafetyError, "attached storage media"):
            fl.select_target_candidate([self.nvme, uasp_bridge_with_hdd], r"\\.\PHYSICALDRIVE2")

        odd_cd = fl.CdromCandidate(
            "E:",
            "asmedia ASMT1153e USB Device",
            r"USBSTOR\CDROM&VEN_ASMEDIA&PROD_ASMT1153E&REV_ID00\123456789116&0",
            r"USB\VID_174C&PID_55AA\123456789116",
        )
        with self.assertRaisesRegex(fl.SafetyError, "optical drive attached: E:"):
            fl.select_target_candidate([self.nvme], None, cdrom_probe=lambda: [odd_cd])

    def test_live_preflight_blocks_bad_conditions(self) -> None:
        rom = make_full_rom(make_config(), make_synthetic_fw(ver=b"\x14\x05\x09\xA1\x82\x00"))

        # Wrong chip ID (e.g. ASM235CM = 0x55, ASM1351 = 0x31)
        with self.assertRaisesRegex(fl.SafetyError, "ASM235CM.*0x55"):
            fl.run_live_preflight(FakeBridgeDevice(rom, chip_id=0x55), self.ugreen_empty)
        with self.assertRaisesRegex(fl.SafetyError, "ASM1351.*0x31"):
            fl.run_live_preflight(FakeBridgeDevice(rom, chip_id=0x31), self.ugreen_empty)

        # Geometry reports attached drive
        with self.assertRaisesRegex(fl.SafetyError, "100,000 bytes"):
            fl.run_live_preflight(FakeBridgeDevice(rom, geom_size=100_000), self.ugreen_empty)

        # TEST UNIT READY says ready
        with self.assertRaisesRegex(fl.SafetyError, "TEST UNIT READY"):
            fl.run_live_preflight(FakeBridgeDevice(rom, tur_ready=True), self.ugreen_empty)

        # 0xE0 config disagrees with 0xE2
        with self.assertRaisesRegex(fl.SafetyError, "Config mismatch"):
            fl.run_live_preflight(FakeBridgeDevice(rom, e0_override=b"\x00" * 128), self.ugreen_empty)

        # 128 KB flash containing upper bank data
        bank1_data = bytes([0xAA] * fl.FLASH_SIZE)
        with self.assertRaisesRegex(fl.SafetyError, "bank 1"):
            fl.run_live_preflight(FakeBridgeDevice(rom, bank1_override=bank1_data), self.ugreen_empty)

        # Valid preflight succeeds (including live ASM1153E rev 0x23)
        pre = fl.run_live_preflight(FakeBridgeDevice(rom, chip_id=0x23), self.ugreen_empty)
        self.assertEqual(pre.chip_id, 0x23)
        self.assertEqual(pre.sram_version, "140509_A1_82_00")


class EndToEndMockedCliTests(unittest.TestCase):
    def test_flash_preserves_config_and_rollback_on_verify_error(self) -> None:
        orig_cfg = make_config(serial="CUSTOM77", mfg="MyBrand", prod="MyBridge", vid=0x1234, pid=0x5678)
        orig_fw = make_synthetic_fw(size=9000, ver=b"\x14\x05\x09\xA1\x82\x00")
        orig_rom = make_full_rom(orig_cfg, orig_fw)

        new_fw = make_synthetic_fw(size=8192, ver=b"\x14\x11\x26\xA1\xEE\x82")
        cand = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "MyBrand MyBridge", "USB", None,
            r"USBSTOR\DISK&VEN_MYBRAND&PROD_BRIDGE\CUSTOM77", r"USB\VID_174C&PID_55AA\CUSTOM77",
        )

        with tempfile.TemporaryDirectory() as tmp:
            fw_path = os.path.join(tmp, "custom.bin")
            bak_dir = os.path.join(tmp, "backups")
            with open(fw_path, "wb") as f:
                f.write(new_fw)

            # 1) Happy path with --allow-custom-fw
            fake_dev = FakeBridgeDevice(orig_rom)
            with (
                mock.patch.object(fl.sys, "platform", "win32"),
                mock.patch.object(fl, "is_admin", return_value=True),
                mock.patch.object(fl, "query_windows_disks", return_value=[cand]),
                mock.patch.object(fl, "WinScsiDevice", return_value=fake_dev),
                mock.patch.object(fl.time, "sleep", return_value=None),
            ):
                rc = fl.main(["--flash", fw_path, "--allow-custom-fw", "--backup-dir", bak_dir, "--yes"])
            self.assertEqual(rc, 0)
            self.assertTrue(fake_dev.reset_called)
            # Original 128B config preserved byte-for-byte
            self.assertEqual(bytes(fake_dev.flash[:128]), orig_cfg)
            self.assertEqual(fake_dev.sram_ver, b"\x14\x11\x26\xA1\xEE\x82")
            self.assertTrue(len(os.listdir(bak_dir)) == 1)

            # 2) Pre-reset verification failure triggers emergency rollback WITHOUT calling 0xE8!
            fake_fail = FakeBridgeDevice(orig_rom)
            # Corrupt all 3 verify attempts by flipping a byte in 0xE2 readback right after new 0xE3 write
            orig_read_bank = fake_fail.sptd
            e2_calls_after_e3 = {"n": 0, "after_e3": False}

            def faulty_sptd(cdb, data_in, tlen, data=None, timeout=30):
                if cdb[0] == 0xE3 and len(data or b"") == len(fl.wrap_firmware_payload(new_fw)):
                    e2_calls_after_e3["after_e3"] = True
                elif cdb[0] == 0xE3:
                    # Emergency rollback E3 clears fault injection
                    e2_calls_after_e3["after_e3"] = False
                if cdb[0] == 0xE2 and cdb[1] == 0 and e2_calls_after_e3["after_e3"]:
                    e2_calls_after_e3["n"] += 1
                    ok, err, st, dl, out, sense = orig_read_bank(cdb, data_in, tlen, data, timeout)
                    bad = bytearray(out)
                    bad[0x500] ^= 0x55
                    return ok, err, st, dl, bytes(bad), sense
                return orig_read_bank(cdb, data_in, tlen, data, timeout)

            fake_fail.sptd = faulty_sptd
            with (
                mock.patch.object(fl.sys, "platform", "win32"),
                mock.patch.object(fl, "is_admin", return_value=True),
                mock.patch.object(fl, "query_windows_disks", return_value=[cand]),
                mock.patch.object(fl, "WinScsiDevice", return_value=fake_fail),
                mock.patch.object(fl.time, "sleep", return_value=None),
            ):
                with self.assertRaisesRegex(fl.SafetyError, "verification failed"):
                    fl.main(["--flash", fw_path, "--allow-custom-fw", "--backup-dir", bak_dir, "--yes"])
            self.assertFalse(fake_fail.reset_called)
            # Pending flash was rolled back to orig_rom before returning!
            self.assertEqual(bytes(fake_fail.pending_flash), orig_rom)

    def test_restore_refuses_foreign_config_without_force(self) -> None:
        live_rom = make_full_rom(make_config(serial="LIVE111"), make_synthetic_fw())
        other_bak = make_full_rom(make_config(serial="OTHER222"), make_synthetic_fw())
        cand = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "ASMT1153e", "USB", None,
            r"USBSTOR\DISK&VEN_ASMEDIA&PROD_ASMT1153E\LIVE111", r"USB\VID_174C&PID_55AA\LIVE111",
        )
        with tempfile.TemporaryDirectory() as tmp:
            bak_path = os.path.join(tmp, "other.bin")
            with open(bak_path, "wb") as f:
                f.write(other_bak)
            fake_dev = FakeBridgeDevice(live_rom)
            with (
                mock.patch.object(fl.sys, "platform", "win32"),
                mock.patch.object(fl, "is_admin", return_value=True),
                mock.patch.object(fl, "query_windows_disks", return_value=[cand]),
                mock.patch.object(fl, "WinScsiDevice", return_value=fake_dev),
            ):
                with self.assertRaisesRegex(fl.SafetyError, "differs from the connected adapter"):
                    fl.main(["--restore", bak_path, "--backup-dir", tmp, "--yes"])
            self.assertFalse(fake_dev.reset_called)

    def test_readonly_check_backup_and_admin_guard(self) -> None:
        live_rom = make_full_rom(make_config(serial="CHK001"), make_synthetic_fw())
        cand = fl.BridgeCandidate(
            r"\\.\PHYSICALDRIVE2", 2, "ASMT1153e", "USB", None,
            r"USBSTOR\DISK&VEN_ASMEDIA&PROD_ASMT1153E\CHK001", r"USB\VID_174C&PID_55AA\CHK001",
        )
        # Non-admin refused cleanly with exit code 2
        with mock.patch.object(fl.sys, "platform", "win32"), mock.patch.object(fl, "is_admin", return_value=False):
            self.assertEqual(fl.main(["--check"]), 2)

        # --check issues zero write/erase/reset commands
        fake_dev = FakeBridgeDevice(live_rom)
        with (
            mock.patch.object(fl.sys, "platform", "win32"),
            mock.patch.object(fl, "is_admin", return_value=True),
            mock.patch.object(fl, "query_windows_disks", return_value=[cand]),
            mock.patch.object(fl, "WinScsiDevice", return_value=fake_dev),
        ):
            self.assertEqual(fl.main([]), 0)
        for write_op in (0xE1, 0xE3, 0xE8):
            self.assertNotIn(write_op, fake_dev.commands_seen)

        # --backup saves exact verified ROM and refuses overwrite
        with tempfile.TemporaryDirectory() as tmp:
            out_bin = os.path.join(tmp, "dump.bin")
            fake_bak = FakeBridgeDevice(live_rom)
            with (
                mock.patch.object(fl.sys, "platform", "win32"),
                mock.patch.object(fl, "is_admin", return_value=True),
                mock.patch.object(fl, "query_windows_disks", return_value=[cand]),
                mock.patch.object(fl, "WinScsiDevice", return_value=fake_bak),
            ):
                self.assertEqual(fl.main(["--backup", out_bin]), 0)
                self.assertEqual(fl._read_bytes(out_bin), live_rom)
                with self.assertRaisesRegex(fl.SafetyError, "existing backup"):
                    fl.main(["--backup", out_bin])


if __name__ == "__main__":
    unittest.main()

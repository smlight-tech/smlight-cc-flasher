"""Tests for firmware module."""

import binascii
from io import StringIO
from unittest.mock import Mock

from intelhex import IntelHex
import pytest

from smlight_cc_flasher.device import CC26xx
from smlight_cc_flasher.firmware import FirmwareFile, Segment


class TestSegment:
    """Tests for Segment dataclass."""

    def test_segment_creation(self):
        """Test creating a segment with valid data."""
        data = bytearray(b"\x01\x02\x03\x04\xff")
        segment = Segment(start=0x1000, end=0x1004, bytes=data)

        assert segment.start == 0x1000
        assert segment.end == 0x1004
        assert segment.size == 4
        assert len(segment.bytes) == 4
        assert segment.bytes == bytearray(b"\x01\x02\x03\x04")

    def test_segment_size_calculation(self):
        """Test that segment size is calculated correctly."""
        data = bytearray(b"\xaa\xbb\xcc\xff")
        segment = Segment(start=0x2000, end=0x2003, bytes=data)

        assert segment.size == 3
        assert segment.end - segment.start == 3

    def test_segment_crc32_calculated(self):
        """Test that CRC32 is calculated during initialization."""
        data = bytearray(b"\x01\x02\x03\x04\xff")
        segment = Segment(start=0x0, end=0x4, bytes=data)

        assert hasattr(segment, "crc32")
        assert isinstance(segment.crc32, int)
        expected_crc = binascii.crc32(bytearray(b"\x01\x02\x03\x04")) & 0xFFFFFFFF
        assert segment.crc32 == expected_crc

    def test_segment_invalid_end_byte(self):
        """Test that segment requires 0xFF as last byte."""
        data = bytearray(b"\x01\x02\x03\x04")
        with pytest.raises(AssertionError, match="Segment data does not end with 0xFF"):
            Segment(start=0x0, end=0x4, bytes=data)

    def test_segment_size_mismatch(self):
        """Test that segment validates size matches data."""
        data = bytearray(b"\x01\x02\xff")
        with pytest.raises(
            AssertionError, match="Segment size does not match data size"
        ):
            Segment(start=0x0, end=0x10, bytes=data)


BOOTLOADER_ENABLED = bytes.fromhex("c5 0f fe c5")


def hex_firmware(records):
    """Create an Intel HEX image with explicitly addressed bytes."""
    ih = IntelHex()
    for address, data in records:
        ih.puts(address, data)
    stream = StringIO()
    ih.write_hex_file(stream)
    stream.seek(0)
    firmware = FirmwareFile()
    firmware.read_hex(stream)
    return firmware


@pytest.mark.parametrize("start", [0x56000, 0x57FA8, 0x57FD8])
def test_bootloader_hex_segment_layout(start):
    """BL_CONFIG is independent of the final segment's start address."""
    address = 0x57FD8
    firmware = hex_firmware(
        [(0, b"\x00" * 16), (start, b"\x00" * (address - start) + BOOTLOADER_ENABLED)]
    )
    assert firmware.check_bootloader(address)


def test_bootloader_hex_not_in_final_segment():
    firmware = hex_firmware([(0x57FD8, BOOTLOADER_ENABLED), (0x60000, b"\x00" * 16)])
    assert firmware.check_bootloader(0x57FD8)


@pytest.mark.parametrize(
    "data",
    [bytes.fromhex("00 0f fe c5"), bytes.fromhex("c5 0f fe 00"), b"\xff" * 4],
)
def test_bootloader_disabled_with_decoy_signature(data):
    """An enabled-looking word at the old offset must not bypass the check."""
    page = bytearray(0x2000)
    page[0x30:0x34] = BOOTLOADER_ENABLED
    page[0x1FD8:0x1FDC] = data
    firmware = hex_firmware([(0x56000, bytes(page))])
    assert not firmware.check_bootloader(0x57FD8)


@pytest.mark.parametrize(
    "records",
    [
        [(0x56030, BOOTLOADER_ENABLED)],
        [(0x57FD8, BOOTLOADER_ENABLED[:3])],
        [(0x57FD8, BOOTLOADER_ENABLED[:1]), (0x57FDB, BOOTLOADER_ENABLED[3:])],
    ],
)
def test_bootloader_missing_or_incomplete(records):
    assert not hex_firmware(records).check_bootloader(0x57FD8)


@pytest.mark.parametrize("start", [0, 0x56000])
def test_bootloader_binary_address(start):
    firmware = FirmwareFile()
    firmware._read_bin(b"\x00" * (0x57FD8 - start) + BOOTLOADER_ENABLED)
    assert firmware.check_bootloader(0x57FD8, binary_start_address=start)
    assert not firmware.check_bootloader(0x57FDC, binary_start_address=start)
    if start:
        assert not firmware.check_bootloader(start - 4, binary_start_address=start)


@pytest.mark.parametrize(
    "m33,size,address",
    [
        (False, 0x20000, 0x1FFD8),
        (False, 0x58000, 0x57FD8),
        (False, 0xB0000, 0xAFFD8),
        (True, 0x100000, 0x50000028),
    ],
)
def test_bootloader_firmware_address(m33, size, address):
    device = CC26xx(Mock(), m33=m33)
    device.size = size
    device.bootloader_address = device.CCFG_BASE + device.CCFG_OFFSET + 0x28
    assert device.bootloader_flash_address == address
    assert hex_firmware([(address, BOOTLOADER_ENABLED)]).check_bootloader(address)

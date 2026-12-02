"""Tests for firmware module."""

import binascii
from io import StringIO

from intelhex import IntelHex
import pytest

from smlight_cc_flasher.exceptions import FwException
from smlight_cc_flasher.firmware import FirmwareFile, Segment, is_intel_hex, is_text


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


def make_hex(data: bytes, start: int = 0x0) -> str:
    """An Intel HEX file of 'data' at 'start', as intelhex writes it."""
    ih = IntelHex()
    ih.frombytes(data, offset=start)
    out = StringIO()
    ih.write_hex_file(out)
    return out.getvalue()


FW = bytes(range(256)) * 4  # 1 KB with every byte value, as a firmware image has


class TestFirmwareType:
    """The type of a firmware file comes from its content (no libmagic)."""

    def test_hex_file(self, tmp_path):
        path = tmp_path / "znp.hex"
        path.write_text(make_hex(FW, 0x1000), newline="\r\n")
        fw = FirmwareFile(path=str(path))
        assert [(s.start, s.end) for s in fw.segments] == [(0x1000, 0x1000 + len(FW))]
        assert bytes(fw.segments[0].bytes) == FW
        assert fw.size == len(FW)

    def test_hex_buffer_with_bom_and_blank_lines(self):
        buffer = b"\xef\xbb\xbf\r\n" + make_hex(FW).encode()
        assert is_intel_hex(buffer)  # never mistaken for a binary because of the BOM
        fw = FirmwareFile(buffer=buffer)
        assert bytes(fw.segments[0].bytes) == FW

    def test_binary_file(self, tmp_path):
        path = tmp_path / "znp.bin"
        path.write_bytes(FW)
        fw = FirmwareFile(path=str(path))
        assert bytes(fw.data) == FW
        assert fw.size == len(FW)
        assert fw.segments == []

    def test_binary_buffer(self):
        fw = FirmwareFile(buffer=FW)
        assert bytes(fw.data) == FW
        assert fw.crc32() == binascii.crc32(FW) & 0xFFFFFFFF

    def test_text_that_is_not_hex_is_refused(self, tmp_path):
        path = tmp_path / "readme.txt"
        path.write_text("SLZB-07p7 firmware, see the release notes\n")
        with pytest.raises(FwException, match="not Intel HEX"):
            FirmwareFile(path=str(path))

    def test_damaged_hex_is_refused(self):
        damaged = make_hex(FW).replace(":10", ":1G", 1).encode()
        with pytest.raises(FwException, match="Damaged Intel HEX"):
            FirmwareFile(buffer=damaged)

    def test_empty_buffer_reads_nothing(self):
        fw = FirmwareFile(buffer=b"")
        assert fw.size == 0
        assert fw.segments == []

    def test_type_checks(self):
        assert is_intel_hex(b":020000040000FA\n:00000001FF\n")
        assert not is_intel_hex(b"\x00\x20\x00\x20:")  # binary that happens to hold ':'
        assert is_text(b"plain text\r\n")
        assert not is_text(FW)
        assert not is_text(b"ascii\x00with nul")

# Copyright (c) 2024, SMLIGHT <smartlight.email@gmail.com>
# SPDX-License-Identifier: Apache-2.0

import binascii
from dataclasses import dataclass, field
from io import StringIO
import logging
import struct
from typing import Any

from intelhex import HexReaderError, IntelHex

from .exceptions import FwException

_LOGGER = logging.getLogger(__name__)


@dataclass
class Segment:
    start: int
    end: int
    size: int = field(init=False)
    bytes: bytearray
    crc32: int = field(init=False)

    def __post_init__(self) -> None:
        self.size = self.end - self.start

        # remove the last byte, which is the empty
        pop = self.bytes.pop()
        assert pop == 255, "Segment data does not end with 0xFF"

        assert len(self.bytes) == self.size, "Segment size does not match data size"
        self.crc32 = binascii.crc32(bytearray(self.bytes)) & 0xFFFFFFFF
        _LOGGER.debug("Segment: 0x%08x, %d bytes", self.start, self.size)


UTF8_BOM = b"\xef\xbb\xbf"


def is_text(content: bytes) -> bool:
    """ASCII without NUL bytes (a UTF-8 BOM first is allowed): a firmware binary always
    has bytes above 0x7F or 0x00."""
    body = content.removeprefix(UTF8_BOM)
    return body.isascii() and b"\x00" not in body


def is_intel_hex(content: bytes) -> bool:
    """Intel HEX: text whose first record (after blank lines) starts with ':'."""
    body = content.removeprefix(UTF8_BOM)
    return is_text(body) and body.lstrip(b" \t\r\n").startswith(b":")


class FirmwareFile:
    segments: list[Segment]
    data: bytearray

    def __init__(
        self,
        *,
        path: str | None = None,
        buffer: bytes | None = None,
    ) -> None:
        """
        Read a firmware file and store its data ready for device programming.

        The file type comes from the content: ASCII text whose first record
        starts with ':' is Intel HEX, other text is refused, anything else is
        a raw binary file.

        In both cases, the file's contents are stored in bytes for subsequent
        usage to program a device or to perform a crc check.

        Parameters:
            path -- A str with the path to the firmware file.

        Attributes:
            data: A bytearray with firmware contents ready to send to the
            device
        """
        self._crc32: int | None = None
        self.segments = []
        self.ih: IntelHex
        self.size = 0
        if path:
            with open(path, "rb") as f:
                content = f.read()
        elif buffer:
            content = bytes(buffer)
        else:
            return

        if is_intel_hex(content):
            _LOGGER.info("Firmware file: Intel Hex")
            try:
                self.read_hex(StringIO(content.removeprefix(UTF8_BOM).decode("ascii")))
            except HexReaderError as err:
                raise FwException(f"Damaged Intel HEX file: {err}") from err
        elif is_text(content):
            raise FwException(
                "Could not determine firmware type: a text file that is not Intel HEX"
            )
        else:
            _LOGGER.info("Firmware file: Raw Binary")
            self._read_bin(content)

    def read_hex(self, path: str | StringIO) -> None:
        self.ih = IntelHex(path)
        self._process_hex()

    async def from_buffer(self, buffer: Any) -> None:
        blob = await buffer.text()
        fobj = StringIO(blob)
        self.ih = IntelHex(fobj)
        self._process_hex()

    def _process_hex(self) -> None:
        for segment in self.ih.segments(min_gap=2048):
            data = bytearray(self.ih.tobinarray(*segment))
            self.segments.append(Segment(segment[0], segment[1], data))
            self.size += len(data)

    def _read_bin(self, source: str | bytes | bytearray) -> None:
        if isinstance(source, str):
            with open(source, "rb") as f:
                self.data = bytearray(f.read())
        else:
            self.data = bytearray(source)
        self.size = len(self.data)

    def crc32(self) -> int:
        """
        Return the crc32 checksum of the firmware image

        Return:
            The firmware's CRC32, ready for comparison with the CRC
            returned by the ROM bootloader's COMMAND_CRC32
        """
        if self._crc32 is None:
            self._crc32 = binascii.crc32(bytearray(self.data)) & 0xFFFFFFFF

        return self._crc32

    def check_bootloader(self, offset: int) -> bool:
        """
        Check if the settings of bootloader in firmware image

        Parameters:
            offset -- The offset to the BL_CONFIG field in the CCFG area

        Return:
            True if the bootloader backdoor is enabled, False otherwise
        """
        data = self.segments[-1].bytes[offset : offset + 4]
        _LOGGER.debug("BL_CONFIG: 0x%08x", struct.unpack("<I", data)[0])  # noqa: UP031

        bl_enabled = data[0] == 0xC5 and data[3] == 0xC5
        bl_pin = data[1]
        active_low = not (data[2] & 0x01)

        if bl_enabled:
            _LOGGER.info("BL_PIN: %d, Active Low: %s", bl_pin, active_low)
        return bl_enabled

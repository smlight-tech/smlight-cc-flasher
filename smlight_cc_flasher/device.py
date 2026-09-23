# Copyright (c) 2024, SMLIGHT <smartlight.email@gmail.com>
# SPDX-License-Identifier: Apache-2.0

import asyncio
from asyncio.exceptions import TimeoutError
import logging
import math
import struct
from typing import Any

from .command import Bootloader, CommandInterface
from .exceptions import CmdException, DeviceException
from .firmware import FirmwareFile

_LOGGER = logging.getLogger(__name__)


def parse_ieee_address(inaddr: str) -> int:
    """Convert an entered IEEE address into an integer."""
    try:
        return int(inaddr, 16)
    except ValueError:
        pass

    parts = []
    if ":" in inaddr:
        parts = inaddr.split(":")
    elif "-" in inaddr:
        parts = inaddr.split("-")

    if len(parts) != 8:
        raise ValueError("Supplied IEEE address is not valid")

    addr = 0
    for i, b in zip(range(8), parts):
        try:
            addr += int(b, 16) << (56 - (i * 8))
        except ValueError:
            raise ValueError("IEEE address contains invalid bytes")
    return addr


class Chip:
    def __init__(self, command_interface: CommandInterface, m33: bool = False) -> None:
        self.command_interface = command_interface

        self.flash_start_addr = 0x00000000
        self.bootloader_dis_val = 0xFFFFFFC5
        self.bootloader_address = 0
        self.page_size = 2048
        self.m33 = m33

    def page_align_up(self, value: int) -> int:
        return int(math.ceil(value / self.page_size) * self.page_size)

    def page_align_down(self, value: int) -> int:
        return int(math.floor(value / self.page_size) * self.page_size)

    def page_to_addr(self, pages: list[int]) -> list[int]:
        addresses = []
        for page in pages:
            addresses.append(int(self.flash_start_addr) + int(page) * self.page_size)
        return addresses

    def set_flash_start_addr(self, addr: int) -> None:
        self.flash_start_addr = addr

    def disable_bootloader(self, force: bool) -> None:
        if not force:
            error_str = (
                "Disabling the bootloader will prevent you from "
                "using this script until you re-enable the "
                "bootloader using JTAG. Use --force if sure.",
            )
            _LOGGER.warning(error_str)
            raise DeviceException("Aborted.")

        pattern = struct.pack("<L", self.bootloader_dis_val)

        if self.command_interface.writeMemory(self.bootloader_address, pattern):
            _LOGGER.info("Set bootloader closed done")
        else:
            raise DeviceException("Set bootloader closed failed")


class CC26xx(Chip):
    # Class constants
    PROTO_MASK_BLE = 0x01
    PROTO_MASK_IEEE = 0x04
    PROTO_MASK_BOTH = 0x05

    _firmware: FirmwareFile
    addr_ieee_address_secondary: int
    size: int
    misc_conf_1_offset: int

    def __init__(
        self,
        command_interface: CommandInterface,
        firmware: FirmwareFile | None = None,
        m33: bool = False,
    ) -> None:
        super().__init__(command_interface, m33)
        self.ieee_address_secondary: int | None = None
        if firmware:
            self._firmware = firmware

        if self.m33:
            self.FCFG_BASE = 0x50000800  # P10
            self.CCFG_BASE = 0x50000000
            self.CCFG_OFFSET = 0x00
            self.CCFG_START = 0x00
            self.page_size = 2048
            self.FLASH_BASE = 0x58030000
        else:
            self.FCFG_BASE = 0x50001000
            self.CCFG_BASE = 0x50003000
            self.page_size = 4096
            self.CCFG_OFFSET = 0x1FB0
            self.CCFG_START = 0x1FA8
            self.FLASH_BASE = 0x40030000

    def set_firmware(self, file: FirmwareFile) -> None:
        self._firmware = file

    async def _read_bytes(self, addr: int) -> bytes:
        """Read memory and assert the result is bytes."""
        result = await self.command_interface.cmdMemRead(addr)
        assert isinstance(result, bytes), "Expected bytes from cmdMemRead"
        return result

    async def async_init(self) -> None:
        fcfg_user_id_offset = 0x294
        fcfg_icepick_id_offset = 0x318
        flash_size_offset = 0x2C
        ieee_address_primary_offset = 0x2F0  # FCFG1
        ieee_address_secondary_offset = 0x18  # CCFG
        bl_config_offset = 0x28
        self.misc_conf_1_offset = 0xA0  # FCFG1

        # Determine CC13xx vs CC26xx via ICEPICK_DEVICE_ID::WAFER_ID and store
        # PG revision
        device_id = await self._read_bytes(self.FCFG_BASE + fcfg_icepick_id_offset)
        wafer_id = (
            ((device_id[3] & 0x0F) << 16) + (device_id[2] << 8) + (device_id[1] & 0xF0)
        ) >> 4
        pg_rev = (device_id[3] & 0xF0) >> 4

        # Read FCFG1_USER_ID to get the package and supported protocols
        user_id = await self._read_bytes(self.FCFG_BASE + fcfg_user_id_offset)
        package = {
            0x00: "4x4mm",
            0x01: "5x5mm",
            0x02: "7x7mm",
            0x03: "Wafer",
            0x04: "2.7x2.7",
            0x05: "7x7mm Q1",
        }.get(user_id[2] & 0x07, "Unknown")

        protocols = user_id[1] >> 4

        # We can now detect the exact device
        _LOGGER.info(
            f"pg_rev = {pg_rev:0x}, protocols = {protocols:0x}, wafer_id = 0x{wafer_id:04x}",
        )

        if wafer_id == 0xB99A:  # CC26x0
            chip = await self._identify_cc26xx(pg_rev, protocols)
        elif wafer_id == 0xB9BE:  # CC13x0
            chip = await self._identify_cc13xx(pg_rev, protocols)
        elif wafer_id == 0xBB41:  # CC13x2/CC26x2
            chip = await self._identify_cc13xx(pg_rev, protocols)
            self.page_size = 8192
        elif wafer_id == 0xBB77:  # CC13x2x7/CC26x2x7
            chip = await self._identify_cc13xx(pg_rev, protocols)
            self.page_size = 8192
        elif wafer_id == 0xBB78:  # CC13x4/CC27x4P
            chip = await self._identify_cc2674(pg_rev)
            self.page_size = 2048
        else:
            raise DeviceException("Unknown wafer_id: 0x%04x", wafer_id)

        flash_size = await self._read_bytes(self.FLASH_BASE + flash_size_offset)
        if self.m33:
            self.size = (
                (((flash_size[1] & 0x03) << 1) + ((flash_size[0] & 0x80) >> 7))
                * 256
                * 1024
            )
        else:
            self.size = flash_size[0] * self.page_size

        self.bootloader_address = self.CCFG_BASE + self.CCFG_OFFSET + bl_config_offset
        self.addr_ieee_address_secondary = (
            self.CCFG_BASE + self.CCFG_OFFSET + ieee_address_secondary_offset
        )

        # Primary IEEE address. Stored with the MSB at the high address
        ieee_addr = await self._read_bytes(
            self.FCFG_BASE + ieee_address_primary_offset + 4
        )
        ieee_addr = ieee_addr[::-1]
        ieee_addr2 = await self._read_bytes(
            self.FCFG_BASE + ieee_address_primary_offset
        )
        ieee_addr += ieee_addr2[::-1]

        _LOGGER.info(
            f"{chip} ({package}): {self.size >> 10}KB Flash, "
            f"CCFG.BL_CONFIG at 0x{self.bootloader_address:08X}"
        )
        _LOGGER.info(
            "Primary IEEE Address: %s", ":".join(f"{x:02x}" for x in ieee_addr)
        )

        ieee_addr_sec = await self._read_bytes(self.addr_ieee_address_secondary + 4)
        ieee_addr_sec = ieee_addr_sec[::-1]
        ieee_addr_sec2 = await self._read_bytes(self.addr_ieee_address_secondary)
        ieee_addr_sec += ieee_addr_sec2[::-1]

        if ieee_addr_sec != b"\xff" * 8:
            self.ieee_address_secondary = int.from_bytes(ieee_addr_sec, byteorder="big")
            _LOGGER.info(
                "Secondary IEEE Address: %s",
                ":".join(f"{x:02x}" for x in ieee_addr_sec),
            )

    async def _identify_cc26xx(self, pg: int, protocols: int) -> str:
        chips_dict = {
            CC26xx.PROTO_MASK_IEEE: "CC2630",
            CC26xx.PROTO_MASK_BLE: "CC2640",
            CC26xx.PROTO_MASK_BOTH: "CC2650",
        }

        chip_str = chips_dict.get(protocols & CC26xx.PROTO_MASK_BOTH, "Unknown")

        if pg == 1:
            pg_str = "PG1.0"
        elif pg == 3:
            pg_str = "PG2.0"
        elif pg == 7:
            pg_str = "PG2.1"
        elif pg == 8 or pg == 0x0B:
            # CC26x0 PG2.2+ or CC26x0R2
            rev_minor = await self._read_bytes(self.FCFG_BASE + self.misc_conf_1_offset)
            rev_minor_int = rev_minor[0]
            if rev_minor_int == 0xFF:
                rev_minor_int = 0x00

            if pg == 8:
                # CC26x0
                pg_str = f"PG2.{(2 + rev_minor_int):d}"
            elif pg == 0x0B:
                # HW revision R2, update Chip name
                chip_str += "R2"
                pg_str = f"PG{1 + (rev_minor_int // 10)}.{rev_minor_int % 10}"

        return f"{chip_str} {pg_str}"

    async def _identify_cc2674(self, pg: int) -> str:
        chip_str = "CC2674"
        if pg == 0:
            pg_str = "PG1"
        elif pg == 1:
            pg_str = "PG2"

        rev_minor = await self._read_bytes(self.FCFG_BASE + self.misc_conf_1_offset)
        rev_minor_int = rev_minor[0]
        if rev_minor_int == 0xFF:
            rev_minor_int = 0x00

        pg_str = f"{pg_str}.{rev_minor_int:d}"

        return f"{chip_str} {pg_str}"

    async def _identify_cc13xx(self, pg: int, protocols: int) -> str:
        chip_str = "CC131x"
        if protocols & CC26xx.PROTO_MASK_IEEE == CC26xx.PROTO_MASK_IEEE:
            chip_str = "CC135x"

        if pg == 0:
            pg_str = "PG1.0"
        if pg == 1:
            pg_str = "PG1.1"
        elif pg == 2 or pg == 3:
            rev_minor = await self._read_bytes(self.FCFG_BASE + self.misc_conf_1_offset)
            rev_minor_int = rev_minor[0]
            if rev_minor_int == 0xFF:
                rev_minor_int = 0x00
            pg_str = f"PG2.{rev_minor_int:d}"
        else:
            pg_str = "PG1.0"

        return f"{chip_str} {pg_str}"

    async def crc(self, address: int, size: int) -> int | None:
        return await self.command_interface.cmdCRC32(address, size)

    # Retries for connect(): the CC26xx ROM bootloader occasionally ACKs the
    # sync bytes right after a cold reset but ignores the first real command.
    # Resetting the chip again and re-syncing fixes it.
    CONNECT_RETRIES = 3
    CONNECT_RETRY_DELAY = 0.2

    async def _connect_once(self) -> None:
        """Sync with the bootloader, check it answers commands, read chip info."""
        try:
            await self.command_interface.sendSynch()
        except TimeoutError:
            raise DeviceException(
                "Can't connect to target. Ensure boot loader "
                "is started. (no answer on synch sequence)"
            )

        # Cheap round-trip before the memory reads of async_init(): a bootloader
        # that ACKed the sync but drops commands is detected here with a clear error.
        try:
            await self.command_interface.cmdPing()
        except CmdException as e:
            raise DeviceException(
                f"Boot loader answered the synch sequence but not the ping command ({e})"
            )

        await self.async_init()

    async def connect(
        self,
        bootloader: Bootloader | None = None,
        retries: int = CONNECT_RETRIES,
    ) -> None:
        """Connect to the bootloader.

        Without a ``bootloader`` this is a single attempt (the caller has already
        put the chip into the bootloader). With one, the chip is reset into the
        bootloader by ``bootloader.invoke_bootloader()`` and, if it does not
        answer, the port is re-opened and the sequence repeated up to
        ``retries`` times.
        """
        if bootloader is None:
            await self._connect_once()
            return

        retries = max(1, retries)
        last_error: Exception | None = None

        for attempt in range(1, retries + 1):
            _LOGGER.debug("Activate bootloader (attempt %d/%d)", attempt, retries)
            await bootloader.invoke_bootloader()
            try:
                await self._connect_once()
                return
            except (DeviceException, CmdException) as e:
                last_error = e
                if attempt == retries:
                    break
                _LOGGER.warning(
                    "Boot loader did not respond (%s), retrying %d/%d",
                    e,
                    attempt + 1,
                    retries,
                )
                await self.command_interface.reopen()
                bootloader.set_transport(self.command_interface.transport)
                await asyncio.sleep(self.CONNECT_RETRY_DELAY)

        assert last_error is not None
        raise last_error

    async def erase(self) -> None:
        ret = await self.erase_bank()
        if ret and self.m33:
            ret = await self.erase_ccfg()
        if ret:
            _LOGGER.info("Erase done")
        else:
            raise DeviceException("Erase failed")

    async def erase_bank(self) -> bool | int | bytes:
        _LOGGER.info("Erasing all main bank flash sectors")
        return await self.command_interface.cmdBankErase()

    async def erase_ccfg(self) -> bool | int | bytes:
        _LOGGER.info("Erasing CCFG")
        return await self.command_interface.cmdEraseSector(self.CCFG_BASE)

    async def read_memory(self, addr: int) -> int | bytes:
        return await self.command_interface.cmdMemRead(addr)

    async def set_ieee_address(self, ieee_addr: int) -> bool:
        formatted_addr = f"{':'.join(f'{b:02x}' for b in struct.pack('>Q', ieee_addr))}"
        _LOGGER.info("Setting IEEE address to %s", formatted_addr)
        ieee_addr_bytes = struct.pack("<Q", ieee_addr)

        if self.m33:
            addr = self.addr_ieee_address_secondary
        else:
            addr = (
                self.size
                - self.page_size
                + (self.addr_ieee_address_secondary - self.CCFG_BASE)
            )

        return await self.command_interface.writeMemory(addr, ieee_addr_bytes)

    async def flash(self, progress_callback: Any = None) -> None:
        if self._firmware.segments:
            for segment in self._firmware.segments:
                msg = (
                    f"Writing {segment.size} bytes starting at address "
                    f"0x{segment.start:08X}"
                )
                _LOGGER.debug(msg)

                await self.command_interface.writeMemory(
                    segment.start, segment.bytes, progress_callback=progress_callback
                )

        else:
            await self.command_interface.writeMemory(
                self.flash_start_addr,
                self._firmware.data,
                progress_callback=progress_callback,
            )

    async def read(self, length: int, output: str) -> None:
        # Round up to a 4-byte boundary
        length = (length + 3) & ~0x03

        _LOGGER.info(
            f"Reading {length} bytes starting at address 0x{self.flash_start_addr:x}",
        )
        with open(output, "wb") as f:
            for i in range(0, length >> 2):
                # reading 4 bytes at a time
                rdata = await self.read_memory(self.flash_start_addr + (i * 4))
                assert isinstance(rdata, bytes), "Expected bytes from read_memory"
                _LOGGER.debug(  # noqa: UP031
                    " 0x%x: 0x%02x%02x%02x%02x",
                    self.flash_start_addr + (i * 4),
                    rdata[0],
                    rdata[1],
                    rdata[2],
                    rdata[3],
                )
                f.write(rdata)

    async def verify(self) -> None:
        if self._firmware.segments:
            crc_list = await self.command_interface.cmdCRC32Segment(self._firmware)

            for idx in range(len(crc_list)):
                if crc_list[idx] == self._firmware.segments[idx].crc32:
                    _LOGGER.info(
                        f"Verified Segment {idx:d} (match: 0x{crc_list[idx]:08x})"
                    )
                else:
                    await self.command_interface.cmdReset()
                    raise Exception(
                        f"NO CRC32 match segment {idx:d}: Local = 0x{crc_list[idx]:x}, "
                        f"Target = 0x{self._firmware.segments[idx].crc32:x}"
                    )
        else:
            crc_local = self._firmware.crc32()
            crc_target = await self.crc(self.flash_start_addr, len(self._firmware.data))

            if crc_local == crc_target:
                _LOGGER.info("Verified (match: 0x%08x)", crc_local)
            else:
                await self.command_interface.cmdReset()
                raise Exception(
                    f"NO CRC32 match: Local = 0x{crc_local:x}, "
                    f"Target = 0x{crc_target:x}"
                )

"""Tests for CC26xx.connect(): retry the bootloader reset + sync when the target
does not answer."""

from asyncio.exceptions import TimeoutError
from unittest.mock import AsyncMock, MagicMock

import pytest

from smlight_cc_flasher.device import CC26xx
from smlight_cc_flasher.exceptions import CmdException, DeviceException
from smlight_cc_flasher.flasher import Flasher


def make_chip(sync_results, ping_results):
    """Build a CC26xx with a fake CommandInterface.

    ``sync_results`` / ``ping_results`` are lists of return values or exceptions,
    consumed one per attempt.
    """
    cmd = MagicMock()
    cmd.sendSynch = AsyncMock(side_effect=sync_results)
    cmd.cmdPing = AsyncMock(side_effect=ping_results)
    cmd.reopen = AsyncMock()
    cmd.transport = MagicMock()

    chip = CC26xx(cmd)
    chip.async_init = AsyncMock()
    chip.CONNECT_RETRY_DELAY = 0

    bootloader = MagicMock()
    bootloader.invoke_bootloader = AsyncMock()
    bootloader.set_transport = MagicMock()
    return chip, cmd, bootloader


@pytest.mark.asyncio
async def test_connect_first_try():
    """Bootloader answers immediately: one reset, no reopen."""
    chip, cmd, bl = make_chip([True], [True])

    await chip.connect(bootloader=bl)

    assert bl.invoke_bootloader.await_count == 1
    assert cmd.reopen.await_count == 0
    assert chip.async_init.await_count == 1


@pytest.mark.asyncio
async def test_connect_retries_when_ping_times_out():
    """Sync ACKed but the first command is ignored (seen on SLZB-07P7)."""
    chip, cmd, bl = make_chip(
        [True, True],
        [CmdException("Timeout waiting for ACK/NACK after '%s'", "Ping"), True],
    )

    await chip.connect(bootloader=bl)

    assert bl.invoke_bootloader.await_count == 2
    assert cmd.reopen.await_count == 1
    bl.set_transport.assert_called_once_with(cmd.transport)
    assert chip.async_init.await_count == 1


@pytest.mark.asyncio
async def test_connect_retries_when_sync_times_out():
    chip, cmd, bl = make_chip([TimeoutError(), True], [True])

    await chip.connect(bootloader=bl)

    assert bl.invoke_bootloader.await_count == 2
    assert cmd.reopen.await_count == 1


@pytest.mark.asyncio
async def test_connect_gives_up_after_retries():
    chip, cmd, bl = make_chip([TimeoutError()] * 3, [])

    with pytest.raises(DeviceException):
        await chip.connect(bootloader=bl, retries=3)

    assert bl.invoke_bootloader.await_count == 3
    assert cmd.reopen.await_count == 2  # no reopen after the last attempt
    assert chip.async_init.await_count == 0


@pytest.mark.asyncio
async def test_connect_without_bootloader_is_single_attempt():
    chip, cmd, bl = make_chip([TimeoutError(), True], [True])

    with pytest.raises(DeviceException):
        await chip.connect()

    assert bl.invoke_bootloader.await_count == 0
    assert cmd.reopen.await_count == 0


@pytest.mark.asyncio
async def test_flasher_connect_uses_retry(mocker):
    """Flasher.connect() delegates to chip.connect(bootloader=..., retries=...)."""
    mock_cmd = mocker.patch("smlight_cc_flasher.flasher.CommandInterface").return_value
    mock_chip = mocker.patch("smlight_cc_flasher.flasher.CC26xx").return_value
    mock_bl = mocker.patch("smlight_cc_flasher.flasher.Bootloader").return_value
    mock_cmd.open = AsyncMock()
    mock_chip.connect = AsyncMock()

    flasher = Flasher("/dev/ttyUSB0")
    await flasher.async_init()
    await flasher.connect(retries=2)

    mock_chip.connect.assert_awaited_once_with(bootloader=mock_bl, retries=2)


@pytest.mark.asyncio
async def test_flasher_set_firmware_allows_flash(mocker):
    """Firmware set via set_firmware() (web tools flow) must be accepted by flash()."""
    mock_cmd = mocker.patch("smlight_cc_flasher.flasher.CommandInterface").return_value
    mock_chip = mocker.patch("smlight_cc_flasher.flasher.CC26xx").return_value
    mocker.patch("smlight_cc_flasher.flasher.Bootloader")
    mock_cmd.open = AsyncMock()
    mock_cmd.cmdReset = AsyncMock()
    mock_cmd.close = AsyncMock()
    mock_chip.erase = AsyncMock()
    mock_chip.flash = AsyncMock()
    mock_chip.verify = AsyncMock()
    mock_chip.set_ieee_address = AsyncMock()
    mock_chip.ieee_address_secondary = None

    flasher = Flasher("/dev/ttyUSB0")
    await flasher.async_init()  # no file / buffer, like smlight-cc-web-tools
    firmware = MagicMock()
    flasher.set_firmware(firmware)

    await flasher.flash()

    assert flasher.firmware is firmware
    mock_chip.set_firmware.assert_called_once_with(firmware)
    mock_chip.flash.assert_awaited_once()


def test_bootloader_init_keeps_state_after_set_transport():
    """Regression: Bootloader must be fully initialised and set_transport() must
    only swap the serial object."""
    from smlight_cc_flasher.command import Bootloader

    transport = MagicMock()
    bl = Bootloader("/dev/ttyUSB0", transport)
    assert bl._smlight_net is False
    assert bl._generic is True
    assert bl._serial is transport.serial

    bl.set_mode("generic2")
    new_transport = MagicMock()
    bl.set_transport(new_transport)
    assert bl._serial is new_transport.serial
    assert bl._generic2 is True  # mode survives a transport swap

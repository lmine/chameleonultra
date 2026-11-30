"""Unit tests for the Sans-I/O Chameleon Ultra wire codec."""

from __future__ import annotations

import pytest

from chameleonultra.protocol.codec import (
    DATA_FRAME_SOF,
    DATA_MAX_LENGTH,
    FrameDecoder,
    Response,
    encode_frame,
    lrc_calc,
)
from chameleonultra.protocol.enums import Command, Status


def test_lrc_calc_two_complement_property() -> None:
    sample = b"\x11\xef\x03\xe8\x00\x00\x00\x00"
    lrc = lrc_calc(sample)
    assert lrc == 0x15
    assert (sum(sample) + lrc) & 0xFF == 0


def test_encode_known_dfu_frame() -> None:
    # Matches resource/tools/enter_dfu_over_ble.py DFUCMD
    frame = encode_frame(Command.ENTER_BOOTLOADER)
    assert frame == b"\x11\xef\x03\xf2\x00\x00\x00\x00\x0b\x00"


def test_encode_frame_rejects_oversized_payload() -> None:
    with pytest.raises(ValueError, match="exceeds maximum"):
        encode_frame(Command.GET_APP_VERSION, data=b"x" * (DATA_MAX_LENGTH + 1))


def test_decoder_byte_by_byte_roundtrip() -> None:
    wire = encode_frame(Command.GET_APP_VERSION, data=b"\x02\x01", status=Status.SUCCESS)
    decoder = FrameDecoder()
    decoded: list[Response] = []
    for i in range(len(wire)):
        decoded.extend(decoder.feed(wire[i : i + 1]))

    assert decoded == [
        Response(cmd=Command.GET_APP_VERSION, status=Status.SUCCESS, data=b"\x02\x01")
    ]


def test_decoder_handles_20_byte_ble_chunks_and_multiple_frames() -> None:
    payload = bytes(range(35))
    frame1 = encode_frame(Command.HF14A_RAW, data=payload, status=Status.HF_TAG_OK)
    frame2 = encode_frame(Command.GET_BATTERY_INFO, data=b"\x0f\xa0\x5a", status=Status.SUCCESS)
    stream = frame1 + frame2

    decoder = FrameDecoder()
    decoded: list[Response] = []
    for offset in range(0, len(stream), 20):
        decoded.extend(decoder.feed(stream[offset : offset + 20]))

    assert len(decoded) == 2
    assert decoded[0].cmd == Command.HF14A_RAW
    assert decoded[0].status == Status.HF_TAG_OK
    assert decoded[0].data == payload
    assert decoded[1].cmd == Command.GET_BATTERY_INFO
    assert decoded[1].data == b"\x0f\xa0\x5a"


def test_decoder_resyncs_after_garbage_and_bad_lrcs() -> None:
    valid = encode_frame(Command.GET_DEVICE_MODEL, data=b"\x00", status=Status.SUCCESS)

    # Garbage bytes before SOF
    decoder = FrameDecoder()
    assert decoder.feed(b"\x00\xff\x12" + valid) == [
        Response(cmd=Command.GET_DEVICE_MODEL, status=Status.SUCCESS, data=b"\x00")
    ]

    # Bad LRC1 then valid frame
    bad_lrc1 = bytearray(valid)
    bad_lrc1[1] ^= 0x01
    decoder.reset()
    assert decoder.feed(bytes(bad_lrc1) + valid) == [
        Response(cmd=Command.GET_DEVICE_MODEL, status=Status.SUCCESS, data=b"\x00")
    ]

    # Bad LRC2 then valid frame
    bad_lrc2 = bytearray(valid)
    bad_lrc2[8] ^= 0x01
    decoder.reset()
    assert decoder.feed(bytes(bad_lrc2) + valid) == [
        Response(cmd=Command.GET_DEVICE_MODEL, status=Status.SUCCESS, data=b"\x00")
    ]

    # Bad LRC3 then valid frame
    bad_lrc3 = bytearray(valid)
    bad_lrc3[-1] ^= 0x01
    decoder.reset()
    assert decoder.feed(bytes(bad_lrc3) + valid) == [
        Response(cmd=Command.GET_DEVICE_MODEL, status=Status.SUCCESS, data=b"\x00")
    ]


def test_decoder_rejects_oversized_length() -> None:
    # Craft header with length = 5000 (> 4096) and valid LRC1/LRC2
    import struct

    hdr = bytearray(struct.pack("!BBHHH", DATA_FRAME_SOF, 0, Command.GET_APP_VERSION, 0, 5000))
    hdr[1] = lrc_calc(hdr[:1])
    hdr.append(lrc_calc(hdr))

    valid = encode_frame(Command.GET_APP_VERSION, data=b"\x02\x00", status=Status.SUCCESS)
    decoder = FrameDecoder()
    assert decoder.feed(bytes(hdr) + valid) == [
        Response(cmd=Command.GET_APP_VERSION, status=Status.SUCCESS, data=b"\x02\x00")
    ]

"""Preliminary IoTVideo (Yoosee/Gwell) LAN relay-frame decoder.

The legacy ``gwell.relay`` parser fails on real IoTVideo captures with
"relay frame length mismatch".  Analysis of ~5k captured UDP frames from a
live camera (device id 7068931554) shows the IoTVideo relay header carries the
frame length in bytes 2..3 rather than bytes 0..1:

    total_length = (frame[3] << 3) | (frame[2] & 7)

This matched 5066/5246 captured frames (96.6%); the remainder are fragmented
or multi-frame datagrams.  Byte 0 is usually 0xC0 (F_RELAY|F_MTPCTRL) and
byte 1 is a type/flags nibble (0x10,0x20,0x30,0x70,0x90,0xA0,0xB0,0xF0...).

The inner payload (after the 4-byte header) carries either control records or
an embedded ``gute`` frame (magic 0x7F) / KCP segment.  Media frames use gute
mode 2/3 (session key) and are NOT decodable without the session key negotiated
during certify; bootstrap/control frames may use mode 0/1 (base key
``www.gwell.cc``).

This module is a *capture-analysis* aid, not a full client.  See
docs/iotvideo-findings.md for what is verified vs still unknown.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC_RELAY = 0xC0
GUTE_MAGIC = 0x7F


def frame_length(frame: bytes) -> int:
    """Total IoTVideo relay frame length from header bytes 2..3."""
    if len(frame) < 4:
        raise ValueError("frame too short")
    return (frame[3] << 3) | (frame[2] & 7)


def looks_like_relay(frame: bytes) -> bool:
    return len(frame) >= 4 and frame_length(frame) == len(frame)


@dataclass(frozen=True)
class IoTVideoFrame:
    flags: int          # byte 0 (usually 0xC0)
    ftype: int          # byte 1 (type/flags)
    length: int
    payload: bytes      # bytes after the 4-byte header

    @property
    def is_ctrl(self) -> bool:
        return bool(self.flags & 0x40)


def parse(frame: bytes) -> IoTVideoFrame:
    if not looks_like_relay(frame):
        raise ValueError("not a single IoTVideo relay frame (length mismatch)")
    return IoTVideoFrame(frame[0], frame[1], frame_length(frame), bytes(frame[4:]))


def find_gute(payload: bytes) -> int:
    """Offset of an embedded gute frame (magic 0x7F) inside a relay payload, or -1."""
    return payload.find(bytes([GUTE_MAGIC]))


def split_datagram(buf: bytes) -> list[bytes]:
    """Split a UDP datagram that packs several relay frames back-to-back."""
    out = []
    j = 0
    while j + 4 <= len(buf):
        ln = (buf[j + 3] << 3) | (buf[j + 2] & 7)
        if ln < 4 or j + ln > len(buf):
            break
        out.append(bytes(buf[j:j + ln]))
        j += ln
    return out

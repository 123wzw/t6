import struct
from dataclasses import dataclass
from typing import Tuple


DEFAULT_MAGIC = 0x5A5A
HEADER_FORMAT = "<HHH"
HEADER_SIZE = struct.calcsize(HEADER_FORMAT)


@dataclass
class PacketHeader:
    magic: int
    length: int
    type: int

    @property
    def is_valid(self) -> bool:
        return self.magic == DEFAULT_MAGIC and self.length >= 0

    def __str__(self) -> str:
        return (
            f"PacketHeader(magic=0x{self.magic:04X}, "
            f"length={self.length}, type=0x{self.type:04X})"
        )


class HeaderParser:
    def __init__(self, magic: int = DEFAULT_MAGIC, header_format: str = HEADER_FORMAT):
        self._magic = magic
        self._header_format = header_format
        self._header_size = struct.calcsize(header_format)

    @property
    def header_size(self) -> int:
        return self._header_size

    @property
    def magic(self) -> int:
        return self._magic

    def parse(self, data: bytes) -> Tuple[PacketHeader, bytes]:
        if len(data) < self._header_size:
            raise ValueError(
                f"Insufficient data for header: need {self._header_size}, "
                f"got {len(data)}"
            )

        header_bytes = data[: self._header_size]
        remaining = data[self._header_size :]

        magic, length, pkt_type = struct.unpack(self._header_format, header_bytes)

        header = PacketHeader(magic=magic, length=length, type=pkt_type)

        if header.magic != self._magic:
            raise ValueError(
                f"Invalid magic number: expected 0x{self._magic:04X}, "
                f"got 0x{header.magic:04X}"
            )

        return header, remaining

    def build(self, pkt_type: int, payload_length: int) -> bytes:
        return struct.pack(
            self._header_format, self._magic, payload_length, pkt_type
        )

import logging
from dataclasses import dataclass
from typing import List, Optional
from parser.header import HeaderParser, PacketHeader


logger = logging.getLogger(__name__)


DEFAULT_MAX_PAYLOAD_LENGTH = 1024 * 1024


@dataclass
class ReassembledMessage:
    header: PacketHeader
    payload: bytes

    @property
    def total_size(self) -> int:
        return self.header.length

    def __str__(self) -> str:
        return (
            f"ReassembledMessage(header={self.header}, "
            f"payload_len={len(self.payload)})"
        )


class StreamReassembler:
    def __init__(
        self,
        header_parser: Optional[HeaderParser] = None,
        max_payload_length: int = DEFAULT_MAX_PAYLOAD_LENGTH,
    ):
        self._header_parser = header_parser or HeaderParser()
        self._max_payload_length = max_payload_length
        self._buffer = bytearray()
        self._skipped_bytes = 0
        self._bad_frames = 0
        self._incomplete_messages = 0
        self._waiting_for_payload = False
        self._expected_next_length = 0

    @property
    def header_size(self) -> int:
        return self._header_parser.header_size

    @property
    def buffer_size(self) -> int:
        return len(self._buffer)

    @property
    def skipped_bytes(self) -> int:
        return self._skipped_bytes

    @property
    def bad_frames(self) -> int:
        return self._bad_frames

    @property
    def incomplete_messages(self) -> int:
        return self._incomplete_messages

    @property
    def is_waiting_for_payload(self) -> bool:
        return self._waiting_for_payload

    @property
    def expected_next_length(self) -> int:
        return self._expected_next_length

    @property
    def max_payload_length(self) -> int:
        return self._max_payload_length

    def feed(self, data: bytes) -> List[ReassembledMessage]:
        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                f"Feed {len(data)} bytes, buffer before: {len(self._buffer)} bytes"
            )

        self._buffer.extend(data)
        messages = self._try_reassemble()

        if logger.isEnabledFor(logging.DEBUG):
            logger.debug(
                f"Reassembled {len(messages)} messages, "
                f"buffer after: {len(self._buffer)} bytes"
            )

        return messages

    def _try_reassemble(self) -> List[ReassembledMessage]:
        messages: List[ReassembledMessage] = []

        while True:
            message = self._try_parse_one()
            if message is None:
                break
            messages.append(message)

        return messages

    def _try_parse_one(self) -> Optional[ReassembledMessage]:
        header_size = self._header_parser.header_size
        buffer_len = len(self._buffer)

        if self._waiting_for_payload:
            needed = self._expected_next_length
            if buffer_len < needed:
                logger.debug(
                    f"Waiting for payload: have {buffer_len}, need {needed}"
                )
                return None
            self._waiting_for_payload = False
            self._expected_next_length = 0

        if buffer_len < header_size:
            logger.debug(
                f"Buffer too small for header: have {buffer_len}, need {header_size}"
            )
            return None

        try:
            header, _ = self._header_parser.parse(bytes(self._buffer))
        except ValueError as e:
            logger.debug(f"Header parse failed: {e}")
            self._bad_frames += 1

            if self._sync_to_next_header():
                return self._try_parse_one()
            return None

        if header.length < 0:
            logger.warning(f"Invalid negative length: {header.length}")
            self._bad_frames += 1
            if self._sync_to_next_header():
                return self._try_parse_one()
            return None

        if header.length > self._max_payload_length:
            logger.warning(
                f"Payload length {header.length} exceeds max "
                f"{self._max_payload_length}, header: {header}"
            )
            self._bad_frames += 1
            if self._sync_to_next_header():
                return self._try_parse_one()
            return None

        total_needed = header_size + header.length

        if buffer_len < total_needed:
            logger.debug(
                f"Incomplete message: have {buffer_len}, "
                f"need {total_needed} (header={header_size}, payload={header.length})"
            )
            self._incomplete_messages += 1
            self._waiting_for_payload = True
            self._expected_next_length = total_needed
            return None

        payload_start = header_size
        payload_end = header_size + header.length
        payload = bytes(self._buffer[payload_start:payload_end])

        del self._buffer[:total_needed]

        return ReassembledMessage(header=header, payload=payload)

    def _sync_to_next_header(self) -> bool:
        header_size = self._header_parser.header_size
        buffer_len = len(self._buffer)

        if buffer_len < header_size:
            logger.debug(
                f"Buffer too small to sync, waiting for more data: {buffer_len} bytes"
            )
            return False

        magic = self._header_parser.magic
        magic_bytes = magic.to_bytes(2, byteorder="little")

        search_start = 1
        while search_start <= buffer_len - header_size:
            idx = self._buffer.find(magic_bytes, search_start)
            if idx == -1:
                logger.debug(
                    f"No magic found in buffer, keeping {header_size - 1} bytes "
                    f"for potential partial header"
                )
                keep = header_size - 1
                if keep > 0:
                    skipped = buffer_len - keep
                    self._skipped_bytes += skipped
                    del self._buffer[:skipped]
                else:
                    self._skipped_bytes += buffer_len
                    self._buffer.clear()
                return False

            try:
                test_header, _ = self._header_parser.parse(
                    bytes(self._buffer[idx : idx + header_size])
                )
                if (
                    test_header.is_valid
                    and 0 <= test_header.length <= self._max_payload_length
                ):
                    skipped = idx
                    self._skipped_bytes += skipped
                    del self._buffer[:idx]
                    logger.debug(
                        f"Synced to next header at offset {idx}, "
                        f"skipped {skipped} bytes"
                    )
                    return True
            except ValueError:
                pass

            search_start = idx + 1

        keep = header_size - 1
        if keep > 0 and buffer_len > keep:
            skipped = buffer_len - keep
            self._skipped_bytes += skipped
            del self._buffer[:skipped]
            logger.debug(f"No sync found, keeping last {keep} bytes")
        else:
            logger.debug("No sync found, buffer too small, waiting")

        return False

    def reset(self):
        self._buffer.clear()
        self._skipped_bytes = 0
        self._bad_frames = 0
        self._incomplete_messages = 0
        self._waiting_for_payload = False
        self._expected_next_length = 0

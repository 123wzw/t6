import struct
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional


@dataclass
class TLVItem:
    tag: int
    length: int
    value: bytes

    def __str__(self) -> str:
        try:
            decoded = self.value.decode("utf-8")
        except UnicodeDecodeError:
            decoded = self.value.hex()
        return f"TLV(tag=0x{self.tag:04X}, len={self.length}, value={decoded})"


@dataclass
class DecodeResult:
    message_type: int
    decode_type: str
    data: Any
    raw_payload: bytes

    def __str__(self) -> str:
        return (
            f"DecodeResult(type=0x{self.message_type:04X}, "
            f"format={self.decode_type}, data={self.data})"
        )


class PayloadDecoder:
    def __init__(self):
        self._protobuf_decoders: Dict[int, Callable[[bytes], Any]] = {}
        self._tlv_decoders: Dict[int, Callable[[List[TLVItem]], Any]] = {}
        self._custom_decoders: Dict[int, Callable[[bytes], Any]] = {}
        self._message_names: Dict[int, str] = {}

    def register_protobuf(
        self,
        message_type: int,
        decoder: Callable[[bytes], Any],
        name: Optional[str] = None,
    ):
        self._protobuf_decoders[message_type] = decoder
        if name:
            self._message_names[message_type] = name

    def register_tlv(
        self,
        message_type: int,
        decoder: Optional[Callable[[List[TLVItem]], Any]] = None,
        name: Optional[str] = None,
    ):
        if decoder is None:
            decoder = lambda items: {item.tag: item.value for item in items}
        self._tlv_decoders[message_type] = decoder
        if name:
            self._message_names[message_type] = name

    def register_custom(
        self,
        message_type: int,
        decoder: Callable[[bytes], Any],
        name: Optional[str] = None,
    ):
        self._custom_decoders[message_type] = decoder
        if name:
            self._message_names[message_type] = name

    def get_message_name(self, message_type: int) -> str:
        return self._message_names.get(message_type, f"MSG_0x{message_type:04X}")

    def decode(self, message_type: int, payload: bytes) -> DecodeResult:
        if message_type in self._protobuf_decoders:
            return self._decode_protobuf(message_type, payload)
        elif message_type in self._tlv_decoders:
            return self._decode_tlv(message_type, payload)
        elif message_type in self._custom_decoders:
            return self._decode_custom(message_type, payload)
        else:
            return self._decode_raw(message_type, payload)

    def _decode_protobuf(self, message_type: int, payload: bytes) -> DecodeResult:
        try:
            decoder = self._protobuf_decoders[message_type]
            message = decoder(payload)
            return DecodeResult(
                message_type=message_type,
                decode_type="protobuf",
                data=self._protobuf_to_dict(message),
                raw_payload=payload,
            )
        except Exception as e:
            return DecodeResult(
                message_type=message_type,
                decode_type="protobuf_error",
                data={"error": str(e), "hex": payload.hex()},
                raw_payload=payload,
            )

    def _decode_tlv(self, message_type: int, payload: bytes) -> DecodeResult:
        try:
            items = self._parse_tlv(payload)
            decoder = self._tlv_decoders[message_type]
            decoded = decoder(items)
            return DecodeResult(
                message_type=message_type,
                decode_type="tlv",
                data=decoded,
                raw_payload=payload,
            )
        except Exception as e:
            return DecodeResult(
                message_type=message_type,
                decode_type="tlv_error",
                data={"error": str(e), "hex": payload.hex()},
                raw_payload=payload,
            )

    def _decode_custom(self, message_type: int, payload: bytes) -> DecodeResult:
        try:
            decoder = self._custom_decoders[message_type]
            data = decoder(payload)
            return DecodeResult(
                message_type=message_type,
                decode_type="custom",
                data=data,
                raw_payload=payload,
            )
        except Exception as e:
            return DecodeResult(
                message_type=message_type,
                decode_type="custom_error",
                data={"error": str(e), "hex": payload.hex()},
                raw_payload=payload,
            )

    def _decode_raw(self, message_type: int, payload: bytes) -> DecodeResult:
        return DecodeResult(
            message_type=message_type,
            decode_type="raw",
            data={"hex": payload.hex(), "len": len(payload)},
            raw_payload=payload,
        )

    @staticmethod
    def _parse_tlv(data: bytes, tag_format: str = "<H", length_format: str = "<H") -> List[TLVItem]:
        items: List[TLVItem] = []
        offset = 0
        tag_size = struct.calcsize(tag_format)
        length_size = struct.calcsize(length_format)

        while offset < len(data):
            if offset + tag_size + length_size > len(data):
                raise ValueError(f"Incomplete TLV header at offset {offset}")

            tag = struct.unpack_from(tag_format, data, offset)[0]
            offset += tag_size

            length = struct.unpack_from(length_format, data, offset)[0]
            offset += length_size

            if offset + length > len(data):
                raise ValueError(
                    f"Incomplete TLV value: tag=0x{tag:04X}, len={length}, "
                    f"remaining={len(data) - offset}"
                )

            value = data[offset : offset + length]
            offset += length

            items.append(TLVItem(tag=tag, length=length, value=value))

        return items

    @staticmethod
    def _protobuf_to_dict(message: Any) -> Dict[str, Any]:
        try:
            from google.protobuf.json_format import MessageToDict

            return MessageToDict(message, preserving_proto_field_name=True)
        except ImportError:
            return {"_str": str(message)}

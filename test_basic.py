#!/usr/bin/env python3
import sys
import os
import struct

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from parser.header import HeaderParser, PacketHeader
from parser.payload_decoder import PayloadDecoder
from stream.reassembler import StreamReassembler


def test_header_parse():
    print("=" * 60)
    print("TEST 1: Header Parser")
    print("=" * 60)

    parser = HeaderParser()
    print(f"Header size: {parser.header_size} bytes")

    payload = b"Hello, World!"
    header_bytes = parser.build(0x0001, len(payload))
    print(f"Built header: {header_bytes.hex()}")

    full_data = header_bytes + payload
    header, remaining = parser.parse(full_data)

    print(f"Parsed header: {header}")
    print(f"Remaining data: {remaining}")
    assert header.type == 0x0001
    assert header.length == len(payload)
    assert remaining == payload
    print("✓ Header parser test passed\n")


def test_payload_decoder():
    print("=" * 60)
    print("TEST 2: Payload Decoder")
    print("=" * 60)

    decoder = PayloadDecoder()

    def decode_login(payload: bytes) -> dict:
        offset = 0
        username_len = payload[offset]
        offset += 1
        username = payload[offset : offset + username_len].decode("utf-8")
        offset += username_len
        password_len = payload[offset]
        offset += 1
        password = payload[offset : offset + password_len].decode("utf-8")
        return {"username": username, "password": password}

    decoder.register_custom(0x0001, decode_login, "CS_LOGIN")
    decoder.register_tlv(0x0100, name="SC_PLAYER_INFO")

    login_payload = bytes([5]) + b"admin" + bytes([8]) + b"password"
    result = decoder.decode(0x0001, login_payload)
    print(f"Custom decode result: {result}")
    assert result.data["username"] == "admin"
    assert result.data["password"] == "password"

    tlv_payload = struct.pack("<HH", 0x0001, 5) + b"hello"
    tlv_payload += struct.pack("<HH", 0x0002, 4) + b"1234"
    result2 = decoder.decode(0x0100, tlv_payload)
    print(f"TLV decode result: {result2}")

    unknown_payload = b"\x01\x02\x03\x04"
    result3 = decoder.decode(0xFFFF, unknown_payload)
    print(f"Raw decode result: {result3}")
    print("✓ Payload decoder test passed\n")


def test_reassembler_basic():
    print("=" * 60)
    print("TEST 3: Stream Reassembler (Basic)")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    payload1 = b"Hello"
    header1 = parser.build(0x0001, len(payload1))
    msg1 = header1 + payload1

    payload2 = b"World"
    header2 = parser.build(0x0002, len(payload2))
    msg2 = header2 + payload2

    messages = reassembler.feed(msg1 + msg2)
    print(f"Reassembled {len(messages)} messages")
    assert len(messages) == 2
    assert messages[0].payload == payload1
    assert messages[1].payload == payload2
    for i, msg in enumerate(messages):
        print(f"  Message {i}: {msg}")
    print("✓ Basic reassembler test passed\n")


def test_reassembler_sticky():
    print("=" * 60)
    print("TEST 4: Stream Reassembler (TCP Sticky Packets)")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    payload = b"Hello, this is a test message!"
    header = parser.build(0x0001, len(payload))
    full_msg = header + payload

    chunk1 = full_msg[:10]
    chunk2 = full_msg[10:20]
    chunk3 = full_msg[20:]

    msgs1 = reassembler.feed(chunk1)
    print(f"After chunk 1: {len(msgs1)} messages")
    assert len(msgs1) == 0

    msgs2 = reassembler.feed(chunk2)
    print(f"After chunk 2: {len(msgs2)} messages")
    assert len(msgs2) == 0

    msgs3 = reassembler.feed(chunk3)
    print(f"After chunk 3: {len(msgs3)} messages")
    assert len(msgs3) == 1
    assert msgs3[0].payload == payload
    print(f"  Reassembled: {msgs3[0]}")
    print("✓ TCP sticky packet test passed\n")


def test_reassembler_split():
    print("=" * 60)
    print("TEST 5: Stream Reassembler (Multiple Split Messages)")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    payload1 = b"First message"
    header1 = parser.build(0x0001, len(payload1))
    msg1 = header1 + payload1

    payload2 = b"Second message that is longer"
    header2 = parser.build(0x0002, len(payload2))
    msg2 = header2 + payload2

    combined = msg1 + msg2
    chunk1 = combined[: len(msg1) + 5]
    chunk2 = combined[len(msg1) + 5 :]

    msgs1 = reassembler.feed(chunk1)
    print(f"After chunk 1: {len(msgs1)} messages")
    assert len(msgs1) == 1
    assert msgs1[0].payload == payload1

    msgs2 = reassembler.feed(chunk2)
    print(f"After chunk 2: {len(msgs2)} messages")
    assert len(msgs2) == 1
    assert msgs2[0].payload == payload2

    print("✓ Multiple split messages test passed\n")


def test_reassembler_sync():
    print("=" * 60)
    print("TEST 6: Stream Reassembler (Sync after Bad Data)")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    garbage = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09"
    payload = b"Valid payload"
    header = parser.build(0x0001, len(payload))
    valid_msg = header + payload

    data = garbage + valid_msg
    messages = reassembler.feed(data)

    print(f"Reassembled {len(messages)} messages")
    print(f"Skipped bytes: {reassembler.skipped_bytes}")
    print(f"Bad frames: {reassembler.bad_frames}")
    assert len(messages) == 1
    assert messages[0].payload == payload
    assert reassembler.skipped_bytes > 0
    print(f"  Reassembled: {messages[0]}")
    print("✓ Sync after bad data test passed\n")


def test_reassembler_half_packet_waiting():
    print("=" * 60)
    print("TEST 7: Half Packet - Waiting for Payload")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    payload = b"Hello, this is a message split across packets!"
    header = parser.build(0x0001, len(payload))
    full_msg = header + payload

    split_point = len(header) + 10
    chunk1 = full_msg[:split_point]
    chunk2 = full_msg[split_point:]

    msgs1 = reassembler.feed(chunk1)
    print(f"After chunk 1 (split at header+10): {len(msgs1)} messages")
    assert len(msgs1) == 0
    assert reassembler.is_waiting_for_payload == True
    assert reassembler.expected_next_length == len(full_msg)
    assert reassembler.incomplete_messages == 1
    print(f"  Buffer size: {reassembler.buffer_size}")
    print(f"  Waiting for payload: {reassembler.is_waiting_for_payload}")
    print(f"  Expected total length: {reassembler.expected_next_length}")

    msgs2 = reassembler.feed(chunk2)
    print(f"After chunk 2: {len(msgs2)} messages")
    assert len(msgs2) == 1
    assert msgs2[0].payload == payload
    assert reassembler.is_waiting_for_payload == False
    print(f"  Reassembled payload: {msgs2[0].payload}")
    print("✓ Half packet waiting test passed\n")


def test_reassembler_partial_header():
    print("=" * 60)
    print("TEST 8: Partial Header - Waiting for Full Header")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)
    header_size = parser.header_size
    print(f"Header size: {header_size}")

    payload = b"test"
    header = parser.build(0x0001, len(payload))
    full_msg = header + payload

    chunk1 = full_msg[:3]
    chunk2 = full_msg[3:]

    msgs1 = reassembler.feed(chunk1)
    print(f"After chunk 1 (3 bytes): {len(msgs1)} messages")
    assert len(msgs1) == 0
    assert reassembler.buffer_size == 3
    assert reassembler.is_waiting_for_payload == False
    print(f"  Buffer size: {reassembler.buffer_size}")

    msgs2 = reassembler.feed(chunk2)
    print(f"After chunk 2: {len(msgs2)} messages")
    assert len(msgs2) == 1
    assert msgs2[0].payload == payload
    print(f"  Reassembled successfully!")
    print("✓ Partial header test passed\n")


def test_reassembler_max_length_protection():
    print("=" * 60)
    print("TEST 9: Max Length Protection")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser, max_payload_length=100)
    print(f"Max payload length: {reassembler.max_payload_length}")

    import struct

    bad_header = struct.pack("<HHH", 0x5A5A, 9999, 0x0001)
    garbage = b"\x00" * 50
    good_payload = b"Valid message"
    good_header = parser.build(0x0002, len(good_payload))
    full_data = bad_header + garbage + good_header + good_payload

    messages = reassembler.feed(full_data)
    print(f"Reassembled {len(messages)} messages")
    print(f"Bad frames: {reassembler.bad_frames}")
    print(f"Skipped bytes: {reassembler.skipped_bytes}")

    assert len(messages) == 1
    assert messages[0].header.type == 0x0002
    assert messages[0].payload == good_payload
    assert reassembler.bad_frames >= 1
    print(f"  Reassembled: {messages[0]}")
    print("✓ Max length protection test passed\n")


def test_reassembler_no_sync_when_waiting():
    print("=" * 60)
    print("TEST 10: No Sync When Waiting for Payload")
    print("=" * 60)

    parser = HeaderParser()
    reassembler = StreamReassembler(parser)

    payload = b"Some data that is not complete"
    header = parser.build(0x0001, len(payload))
    full_msg = header + payload

    chunk1 = full_msg[:len(header) + 5]

    msgs1 = reassembler.feed(chunk1)
    print(f"After chunk 1: {len(msgs1)} messages")
    assert len(msgs1) == 0
    assert reassembler.is_waiting_for_payload == True
    old_buffer_size = reassembler.buffer_size

    chunk2 = full_msg[len(header) + 5:]
    msgs2 = reassembler.feed(chunk2)
    print(f"After chunk 2: {len(msgs2)} messages")
    assert len(msgs2) == 1
    assert msgs2[0].payload == payload
    assert reassembler.is_waiting_for_payload == False
    print(f"  Reassembled: {msgs2[0].payload}")
    print("✓ No sync when waiting test passed\n")


def main():
    print("\n" + "╔" + "═" * 58 + "╗")
    print("║           proto-sniffer Basic Tests                    ║")
    print("╚" + "═" * 58 + "╝\n")

    try:
        test_header_parse()
        test_payload_decoder()
        test_reassembler_basic()
        test_reassembler_sticky()
        test_reassembler_split()
        test_reassembler_sync()
        test_reassembler_half_packet_waiting()
        test_reassembler_partial_header()
        test_reassembler_max_length_protection()
        test_reassembler_no_sync_when_waiting()

        print("=" * 60)
        print("ALL TESTS PASSED! ✓")
        print("=" * 60)
        return 0
    except AssertionError as e:
        print(f"\n✗ TEST FAILED: {e}")
        import traceback

        traceback.print_exc()
        return 1
    except Exception as e:
        print(f"\n✗ ERROR: {e}")
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())

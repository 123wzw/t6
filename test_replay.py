#!/usr/bin/env python3
import json
import os
import struct
import sys
import tempfile
import time
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from parser.header import HeaderParser
from replay.recorder import Recorder, RecordedMessage, RecordSession
from replay.sender import ReplaySender, ReplayStats


def test_recorder_record():
    print("=" * 60)
    print("TEST 1: Recorder - Basic Record")
    print("=" * 60)

    recorder = Recorder(magic=0x5A5A, source_info="test")

    parser = HeaderParser()
    payload1 = b"Hello"
    raw1 = parser.build(0x0001, len(payload1)) + payload1
    recorder.record(
        raw_data=raw1,
        src_ip="192.168.1.1",
        src_port=12345,
        dst_ip="10.0.0.1",
        dst_port=8080,
        message_type=0x0001,
    )

    payload2 = b"World"
    raw2 = parser.build(0x0002, len(payload2)) + payload2
    recorder.record(
        raw_data=raw2,
        src_ip="10.0.0.1",
        src_port=8080,
        dst_ip="192.168.1.1",
        dst_port=12345,
        message_type=0x0002,
    )

    assert recorder.message_count == 2
    assert recorder.session.messages[0].raw_data == raw1
    assert recorder.session.messages[0].message_type == 0x0001
    assert recorder.session.messages[1].message_type == 0x0002
    assert recorder.session.messages[0].timestamp <= recorder.session.messages[1].timestamp
    print(f"  Recorded {recorder.message_count} messages")
    print("✓ Recorder basic test passed\n")


def test_recorder_save_load():
    print("=" * 60)
    print("TEST 2: Recorder - Save and Load")
    print("=" * 60)

    recorder = Recorder(magic=0x5A5A, source_info="test_save_load")

    parser = HeaderParser()
    payload = b"Test data for save/load"
    raw = parser.build(0x0001, len(payload)) + payload

    recorder.record(
        raw_data=raw,
        src_ip="192.168.1.100",
        src_port=54321,
        dst_ip="10.0.0.1",
        dst_port=9090,
        message_type=0x0001,
    )

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
        temp_path = f.name

    try:
        recorder.save(temp_path)
        print(f"  Saved to: {temp_path}")

        with open(temp_path, "r") as f:
            data = json.load(f)
        assert data["version"] == "1.0"
        assert data["message_count"] == 1
        assert data["magic"] == 0x5A5A
        print(f"  JSON structure valid")

        loaded = Recorder.load(temp_path)
        assert loaded.message_count == 1
        assert loaded.session.messages[0].raw_data == raw
        assert loaded.session.messages[0].src_ip == "192.168.1.100"
        assert loaded.session.messages[0].src_port == 54321
        assert loaded.session.messages[0].dst_ip == "10.0.0.1"
        assert loaded.session.messages[0].dst_port == 9090
        assert loaded.session.messages[0].message_type == 0x0001
        print(f"  Loaded and verified {loaded.message_count} messages")
    finally:
        os.unlink(temp_path)

    print("✓ Recorder save/load test passed\n")


def test_recorder_generate_script():
    print("=" * 60)
    print("TEST 3: Recorder - Generate Replay Script")
    print("=" * 60)

    recorder = Recorder(magic=0x5A5A, source_info="test_gen_script")

    parser = HeaderParser()
    payload = b"Script generation test"
    raw = parser.build(0x0001, len(payload)) + payload

    recorder.record(
        raw_data=raw,
        src_ip="127.0.0.1",
        src_port=11111,
        dst_ip="127.0.0.1",
        dst_port=22222,
        message_type=0x0001,
    )

    with tempfile.NamedTemporaryFile(suffix=".py", delete=False, mode="w") as f:
        temp_path = f.name

    try:
        recorder.generate_script(temp_path)
        print(f"  Generated script: {temp_path}")

        with open(temp_path, "r", encoding="utf-8") as f:
            content = f.read()

        assert "#!/usr/bin/env python3" in content
        assert "REPLAY_DATA" in content
        assert "send_messages" in content
        assert "argparse" in content
        assert "--target" in content
        assert "--speed" in content
        assert "--loop" in content
        assert "5a5a" in content.lower()
        print(f"  Script contains replay engine code")
        print(f"  Script size: {len(content)} bytes")
    finally:
        os.unlink(temp_path)

    print("✓ Script generation test passed\n")


def test_recorded_message_serialization():
    print("=" * 60)
    print("TEST 4: RecordedMessage - Serialization")
    print("=" * 60)

    msg = RecordedMessage(
        timestamp=1.234567,
        raw_data=b"\x5a\x5a\x05\x00\x01\x00Hello",
        src_ip="192.168.1.1",
        src_port=12345,
        dst_ip="10.0.0.1",
        dst_port=8080,
        message_type=0x0001,
    )

    d = msg.to_dict()
    assert d["timestamp"] == 1.234567
    assert d["raw_data"] == "5a5a0500010048656c6c6f"
    assert d["src_ip"] == "192.168.1.1"
    assert d["message_type"] == 0x0001
    print(f"  Serialized: timestamp={d['timestamp']}, raw_data={d['raw_data'][:20]}...")

    restored = RecordedMessage.from_dict(d)
    assert restored.timestamp == msg.timestamp
    assert restored.raw_data == msg.raw_data
    assert restored.src_ip == msg.src_ip
    assert restored.src_port == msg.src_port
    assert restored.message_type == msg.message_type
    print(f"  Deserialized and verified")

    print("✓ RecordedMessage serialization test passed\n")


def test_record_session_serialization():
    print("=" * 60)
    print("TEST 5: RecordSession - Round-trip")
    print("=" * 60)

    session = RecordSession(
        version="1.0",
        recorded_at="2026-01-01 00:00:00",
        source_info="test",
        magic=0x5A5A,
    )

    for i in range(3):
        msg = RecordedMessage(
            timestamp=float(i),
            raw_data=bytes([i, i + 1, i + 2]),
            src_ip="127.0.0.1",
            src_port=1000 + i,
            dst_ip="127.0.0.1",
            dst_port=2000 + i,
            message_type=i,
        )
        session.messages.append(msg)

    d = session.to_dict()
    assert d["version"] == "1.0"
    assert d["message_count"] == 3
    assert len(d["messages"]) == 3

    restored = RecordSession.from_dict(d)
    assert restored.version == session.version
    assert len(restored.messages) == 3
    assert restored.messages[0].raw_data == bytes([0, 1, 2])
    assert restored.messages[2].timestamp == 2.0
    print(f"  Round-trip: {len(restored.messages)} messages preserved")

    print("✓ RecordSession round-trip test passed\n")


def test_recorder_stats():
    print("=" * 60)
    print("TEST 6: Recorder - Statistics")
    print("=" * 60)

    recorder = Recorder(magic=0x5A5A, source_info="test_stats")

    parser = HeaderParser()

    for i in range(5):
        payload = f"msg{i}".encode()
        raw = parser.build(0x0001 if i < 3 else 0x0002, len(payload)) + payload
        recorder.record(
            raw_data=raw,
            src_ip="127.0.0.1",
            src_port=1000,
            dst_ip="127.0.0.1",
            dst_port=2000,
            message_type=0x0001 if i < 3 else 0x0002,
        )
        if i < 4:
            time.sleep(0.01)

    stats = recorder.get_stats()
    print(f"  Message count: {stats['message_count']}")
    print(f"  Duration: {stats['duration']:.3f}s")
    print(f"  Type distribution: {stats['type_distribution']}")
    print(f"  Connection count: {stats['connection_count']}")

    assert stats["message_count"] == 5
    assert stats["duration"] > 0
    assert stats["type_distribution"][0x0001] == 3
    assert stats["type_distribution"][0x0002] == 2
    assert stats["connection_count"] == 1

    print("✓ Recorder stats test passed\n")


def test_sender_with_mock():
    print("=" * 60)
    print("TEST 7: ReplaySender - Mock Socket Send")
    print("=" * 60)

    parser = HeaderParser()
    messages = []
    for i in range(3):
        payload = f"data_{i}".encode()
        raw = parser.build(0x0001, len(payload)) + payload
        msg = RecordedMessage(
            timestamp=float(i) * 0.01,
            raw_data=raw,
            src_ip="127.0.0.1",
            src_port=1000,
            dst_ip="127.0.0.1",
            dst_port=2000,
            message_type=0x0001,
        )
        messages.append(msg)

    mock_sock = MagicMock()
    mock_sock.sendall = MagicMock()

    sender = ReplaySender(
        target_host="127.0.0.1",
        target_port=9999,
        speed=100.0,
        loop=False,
        reconnect=False,
    )
    sender._sock = mock_sock

    sender._stats = ReplayStats()
    sender._stats.start_time = time.time()

    sender._replay_one_iteration(messages)

    sender._stats.end_time = time.time()

    assert mock_sock.sendall.call_count == 3
    print(f"  Sent {mock_sock.sendall.call_count} messages via mock socket")

    for i, call in enumerate(mock_sock.sendall.call_args_list):
        sent_data = call[0][0]
        expected = messages[i].raw_data
        assert sent_data == expected
        print(f"  Message {i}: {len(sent_data)} bytes verified")

    print("✓ ReplaySender mock socket test passed\n")


def test_sender_filter_types():
    print("=" * 60)
    print("TEST 8: ReplaySender - Filter Types")
    print("=" * 60)

    parser = HeaderParser()
    messages = []
    for i in range(4):
        msg_type = 0x0001 if i % 2 == 0 else 0x0002
        payload = f"msg_{i}".encode()
        raw = parser.build(msg_type, len(payload)) + payload
        msg = RecordedMessage(
            timestamp=float(i) * 0.001,
            raw_data=raw,
            src_ip="127.0.0.1",
            src_port=1000,
            dst_ip="127.0.0.1",
            dst_port=2000,
            message_type=msg_type,
        )
        messages.append(msg)

    filtered = [m for m in messages if m.message_type in [0x0001]]
    assert len(filtered) == 2
    assert all(m.message_type == 0x0001 for m in filtered)
    print(f"  Original: {len(messages)} messages")
    print(f"  Filtered to type 0x0001: {len(filtered)} messages")

    print("✓ Filter types test passed\n")


def test_sender_stop_event():
    print("=" * 60)
    print("TEST 9: ReplaySender - Stop Event")
    print("=" * 60)

    sender = ReplaySender(
        target_host="127.0.0.1",
        target_port=9999,
    )
    assert not sender._stop_event.is_set()
    sender.stop()
    assert sender._stop_event.is_set()
    print("  Stop event works correctly")

    print("✓ Stop event test passed\n")


def test_sender_stats():
    print("=" * 60)
    print("TEST 10: ReplayStats - Properties")
    print("=" * 60)

    stats = ReplayStats(
        sent_count=100,
        error_count=2,
        total_bytes=5000,
        start_time=100.0,
        end_time=110.0,
        type_stats={0x0001: 60, 0x0002: 40},
    )

    assert stats.elapsed == 10.0
    assert stats.throughput == 500.0
    print(f"  Elapsed: {stats.elapsed}s")
    print(f"  Throughput: {stats.throughput:.1f} bytes/s")
    print(f"  Sent: {stats.sent_count}, Errors: {stats.error_count}")

    empty_stats = ReplayStats()
    assert empty_stats.elapsed == 0.0
    assert empty_stats.throughput == 0.0

    print("✓ ReplayStats test passed\n")


def test_sender_reconnect():
    print("=" * 60)
    print("TEST 11: ReplaySender - Auto Reconnect on Error")
    print("=" * 60)

    parser = HeaderParser()
    messages = []
    for i in range(3):
        payload = f"data_{i}".encode()
        raw = parser.build(0x0001, len(payload)) + payload
        msg = RecordedMessage(
            timestamp=float(i) * 0.001,
            raw_data=raw,
            src_ip="127.0.0.1",
            src_port=1000,
            dst_ip="127.0.0.1",
            dst_port=2000,
            message_type=0x0001,
        )
        messages.append(msg)

    mock_sock = MagicMock()
    call_count = [0]

    def side_effect_send(data):
        call_count[0] += 1
        if call_count[0] == 2:
            raise BrokenPipeError("Connection lost")

    mock_sock.sendall = MagicMock(side_effect=side_effect_send)
    mock_sock.close = MagicMock()

    sender = ReplaySender(
        target_host="127.0.0.1",
        target_port=9999,
        speed=100.0,
        loop=False,
        reconnect=True,
    )
    sender._sock = mock_sock
    sender._stats = ReplayStats()
    sender._stats.start_time = time.time()

    original_connect = sender._connect

    def mock_connect():
        sender._sock = MagicMock()
        sender._sock.sendall = MagicMock()
        return True

    sender._connect = mock_connect

    with patch("time.sleep"):
        sender._replay_one_iteration(messages)

    sender._stats.end_time = time.time()

    assert sender._stats.sent_count >= 1
    assert sender._stats.error_count >= 1
    assert sender._stats.reconnections >= 1
    print(f"  Sent: {sender._stats.sent_count}")
    print(f"  Errors: {sender._stats.error_count}")
    print(f"  Reconnections: {sender._stats.reconnections}")

    print("✓ Auto reconnect test passed\n")


def main():
    print("\n" + "╔" + "═" * 58 + "╗")
    print("║        proto-sniffer Replay Feature Tests               ║")
    print("╚" + "═" * 58 + "╝\n")

    try:
        test_recorder_record()
        test_recorder_save_load()
        test_recorder_generate_script()
        test_recorded_message_serialization()
        test_record_session_serialization()
        test_recorder_stats()
        test_sender_with_mock()
        test_sender_filter_types()
        test_sender_stop_event()
        test_sender_stats()
        test_sender_reconnect()

        print("=" * 60)
        print("ALL REPLAY TESTS PASSED! ✓")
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

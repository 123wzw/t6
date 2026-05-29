import json
import time
from dataclasses import dataclass, field
from typing import List, Optional


RECORD_FORMAT_VERSION = "1.0"


@dataclass
class RecordedMessage:
    timestamp: float
    raw_data: bytes
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    message_type: int

    def to_dict(self) -> dict:
        return {
            "timestamp": round(self.timestamp, 6),
            "raw_data": self.raw_data.hex(),
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "message_type": self.message_type,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "RecordedMessage":
        return cls(
            timestamp=d["timestamp"],
            raw_data=bytes.fromhex(d["raw_data"]),
            src_ip=d["src_ip"],
            src_port=d["src_port"],
            dst_ip=d["dst_ip"],
            dst_port=d["dst_port"],
            message_type=d["message_type"],
        )


@dataclass
class RecordSession:
    version: str = RECORD_FORMAT_VERSION
    recorded_at: str = ""
    source_info: str = ""
    magic: int = 0x5A5A
    messages: List[RecordedMessage] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "version": self.version,
            "recorded_at": self.recorded_at,
            "source_info": self.source_info,
            "magic": self.magic,
            "message_count": len(self.messages),
            "messages": [m.to_dict() for m in self.messages],
        }

    @classmethod
    def from_dict(cls, d: dict) -> "RecordSession":
        session = cls(
            version=d.get("version", RECORD_FORMAT_VERSION),
            recorded_at=d.get("recorded_at", ""),
            source_info=d.get("source_info", ""),
            magic=d.get("magic", 0x5A5A),
        )
        for msg_data in d.get("messages", []):
            session.messages.append(RecordedMessage.from_dict(msg_data))
        return session


class Recorder:
    def __init__(self, magic: int = 0x5A5A, source_info: str = ""):
        self._session = RecordSession(
            magic=magic,
            source_info=source_info,
            recorded_at=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime()),
        )
        self._start_time: Optional[float] = None

    @property
    def message_count(self) -> int:
        return len(self._session.messages)

    @property
    def session(self) -> RecordSession:
        return self._session

    def record(
        self,
        raw_data: bytes,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        message_type: int,
    ) -> None:
        now = time.time()
        if self._start_time is None:
            self._start_time = now

        relative_ts = now - self._start_time

        msg = RecordedMessage(
            timestamp=relative_ts,
            raw_data=raw_data,
            src_ip=src_ip,
            src_port=src_port,
            dst_ip=dst_ip,
            dst_port=dst_port,
            message_type=message_type,
        )
        self._session.messages.append(msg)

    def save(self, file_path: str) -> None:
        with open(file_path, "w", encoding="utf-8") as f:
            json.dump(self._session.to_dict(), f, ensure_ascii=False, indent=2)

    @classmethod
    def load(cls, file_path: str) -> "Recorder":
        with open(file_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        session = RecordSession.from_dict(data)

        recorder = cls(magic=session.magic, source_info=session.source_info)
        recorder._session = session
        if session.messages:
            recorder._start_time = 0.0

        return recorder

    def generate_script(self, file_path: str) -> None:
        session_dict = self._session.to_dict()
        json_data = json.dumps(session_dict, ensure_ascii=False, indent=2)

        script = _REPLAY_SCRIPT_TEMPLATE.replace("__REPLAY_DATA_PLACEHOLDER__", json_data)

        with open(file_path, "w", encoding="utf-8") as f:
            f.write(script)

    def get_stats(self) -> dict:
        if not self._session.messages:
            return {
                "message_count": 0,
                "duration": 0.0,
                "type_distribution": {},
                "connection_count": 0,
            }

        types = {}
        connections = set()
        for msg in self._session.messages:
            types[msg.message_type] = types.get(msg.message_type, 0) + 1
            conn = (msg.src_ip, msg.src_port, msg.dst_ip, msg.dst_port)
            connections.add(conn)

        first_ts = self._session.messages[0].timestamp
        last_ts = self._session.messages[-1].timestamp

        return {
            "message_count": len(self._session.messages),
            "duration": round(last_ts - first_ts, 3),
            "type_distribution": types,
            "connection_count": len(connections),
        }


_REPLAY_SCRIPT_TEMPLATE = r'''#!/usr/bin/env python3
import json
import socket
import struct
import sys
import time
import argparse
import threading
from concurrent.futures import ThreadPoolExecutor


REPLAY_DATA = __REPLAY_DATA_PLACEHOLDER__


def parse_target(target_str):
    parts = target_str.rsplit(":", 1)
    if len(parts) != 2:
        raise ValueError(f"Invalid target format: {target_str}, expected IP:PORT")
    return parts[0], int(parts[1])


def send_messages(messages, target_host, target_port, speed, loop, stats):
    sock = None
    sent_count = 0
    error_count = 0
    total_bytes = 0

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(10)
        sock.connect((target_host, target_port))
        print(f"Connected to {target_host}:{target_port}")
    except Exception as e:
        print(f"Connection failed: {e}", file=sys.stderr)
        return

    iteration = 0
    try:
        while loop or iteration == 0:
            iteration += 1
            if loop:
                print(f"\n--- Iteration {iteration} ---")

            prev_ts = None
            for msg in messages:
                if prev_ts is not None:
                    delay = (msg["timestamp"] - prev_ts) / speed
                    if delay > 0:
                        time.sleep(delay)
                prev_ts = msg["timestamp"]

                raw_bytes = bytes.fromhex(msg["raw_data"])
                try:
                    sock.sendall(raw_bytes)
                    sent_count += 1
                    total_bytes += len(raw_bytes)
                    msg_type = msg.get("message_type", 0)
                    ts_display = f"{msg['timestamp']:.3f}s"
                    print(
                        f"  [{ts_display}] Sent {len(raw_bytes)} bytes "
                        f"type=0x{msg_type:04X} -> {target_host}:{target_port}"
                    )
                except Exception as e:
                    error_count += 1
                    print(f"  Send error: {e}", file=sys.stderr)
                    try:
                        sock.close()
                    except Exception:
                        pass
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(10)
                    try:
                        sock.connect((target_host, target_port))
                        print(f"  Reconnected to {target_host}:{target_port}")
                    except Exception as re_err:
                        print(f"  Reconnect failed: {re_err}", file=sys.stderr)
                        break

    except KeyboardInterrupt:
        print("\nReplay interrupted by user")
    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass

    stats["sent"] = sent_count
    stats["errors"] = error_count
    stats["bytes"] = total_bytes


def main():
    parser = argparse.ArgumentParser(
        prog="proto-replay",
        description="Replay recorded protocol traffic to a target server",
    )
    parser.add_argument(
        "-t", "--target",
        required=True,
        metavar="IP:PORT",
        help="Target address to send replay data (e.g. 127.0.0.1:8080)",
    )
    parser.add_argument(
        "-s", "--speed",
        type=float,
        default=1.0,
        help="Replay speed multiplier (default: 1.0)",
    )
    parser.add_argument(
        "--loop",
        action="store_true",
        help="Loop replay indefinitely",
    )
    parser.add_argument(
        "--filter-type",
        type=lambda x: int(x, 0),
        action="append",
        metavar="TYPE",
        help="Only replay messages of this type (hex, e.g. 0x0001)",
    )
    parser.add_argument(
        "--parallel",
        type=int,
        default=1,
        metavar="N",
        help="Number of parallel connections (default: 1)",
    )

    args = parser.parse_args()

    try:
        target_host, target_port = parse_target(args.target)
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    session = REPLAY_DATA
    messages = session.get("messages", [])

    if not messages:
        print("No messages to replay")
        return 1

    if args.filter_type:
        messages = [m for m in messages if m.get("message_type") in args.filter_type]
        print(f"Filtered to {len(messages)} messages (types: {[hex(t) for t in args.filter_type]})")

    print("=" * 60)
    print("  proto-sniffer Traffic Replay")
    print("=" * 60)
    print(f"  Target:     {target_host}:{target_port}")
    print(f"  Speed:      {args.speed}x")
    print(f"  Loop:       {args.loop}")
    print(f"  Messages:   {len(messages)}")
    print(f"  Parallel:   {args.parallel}")
    print(f"  Duration:   ~{session.get('message_count', 0)} messages")
    print("=" * 60)
    print()

    stats_list = []
    threads = []

    for i in range(args.parallel):
        s = {"sent": 0, "errors": 0, "bytes": 0}
        stats_list.append(s)
        t = threading.Thread(
            target=send_messages,
            args=(messages, target_host, target_port, args.speed, args.loop, s),
            daemon=True,
        )
        threads.append(t)
        t.start()

    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("\nReplay stopped")

    total_sent = sum(s["sent"] for s in stats_list)
    total_errors = sum(s["errors"] for s in stats_list)
    total_bytes = sum(s["bytes"] for s in stats_list)

    print("\n" + "=" * 60)
    print("  Replay Summary")
    print("=" * 60)
    print(f"  Total Sent:    {total_sent} messages")
    print(f"  Total Errors:  {total_errors}")
    print(f"  Total Bytes:   {total_bytes}")
    print("=" * 60)

    return 0


if __name__ == "__main__":
    sys.exit(main())
'''

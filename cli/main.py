#!/usr/bin/env python3
import argparse
import json
import sys
import time
from collections import defaultdict
from typing import Callable, Dict, List, Optional, Tuple

from parser.header import HeaderParser
from parser.payload_decoder import PayloadDecoder, DecodeResult
from stream.reassembler import StreamReassembler, ReassembledMessage
from replay.recorder import Recorder, RecordedMessage
from replay.sender import ReplaySender


BANNER = r"""
╔═══════════════════════════════════════════════════════════╗
║              _           _            _  __              ║
║  _ __  _ __| |_ ___     | | ___ _ __ (_)/ _| ___ _ __    ║
║ | '_ \| '__| __/ _ \ _  | |/ _ \ '_ \| | |_ / _ \ '__|   ║
║ | |_) | |  | || (_) | |_| |  __/ | | | |  _|  __/ |      ║
║ | .__/|_|   \__\___/ \___/ \___|_| |_|_|_|  \___|_|      ║
║ |_|                                                      ║
║              Custom Protocol Sniffer v1.0                ║
╚═══════════════════════════════════════════════════════════╝
"""


class ConnectionKey:
    def __init__(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int):
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port

    def canonical(self) -> Tuple[str, str]:
        a = f"{self.src_ip}:{self.src_port}"
        b = f"{self.dst_ip}:{self.dst_port}"
        return (a, b) if a < b else (b, a)

    def __hash__(self):
        return hash(self.canonical())

    def __eq__(self, other):
        if not isinstance(other, ConnectionKey):
            return False
        return self.canonical() == other.canonical()

    def __str__(self):
        return f"{self.src_ip}:{self.src_port} <-> {self.dst_ip}:{self.dst_port}"


class SnifferSession:
    def __init__(
        self,
        header_parser: Optional[HeaderParser] = None,
        decoder: Optional[PayloadDecoder] = None,
        recorder: Optional[Recorder] = None,
        on_message: Optional[Callable] = None,
    ):
        self._header_parser = header_parser or HeaderParser()
        self._decoder = decoder or PayloadDecoder()
        self._recorder = recorder
        self._on_message = on_message
        self._reassemblers: Dict[ConnectionKey, StreamReassembler] = {}
        self._message_count = 0
        self._start_time = time.time()
        self._stats = defaultdict(int)

    @property
    def decoder(self) -> PayloadDecoder:
        return self._decoder

    @property
    def recorder(self) -> Optional[Recorder]:
        return self._recorder

    @recorder.setter
    def recorder(self, value: Recorder):
        self._recorder = value

    def _get_reassembler(self, key: ConnectionKey) -> StreamReassembler:
        if key not in self._reassemblers:
            self._reassemblers[key] = StreamReassembler(self._header_parser)
        return self._reassemblers[key]

    def process_tcp_data(
        self,
        src_ip: str,
        src_port: int,
        dst_ip: str,
        dst_port: int,
        data: bytes,
        output_format: str = "text",
    ) -> None:
        key = ConnectionKey(src_ip, src_port, dst_ip, dst_port)
        reassembler = self._get_reassembler(key)

        messages = reassembler.feed(data)

        for msg in messages:
            self._message_count += 1
            self._stats[msg.header.type] += 1
            decoded = self._decoder.decode(msg.header.type, msg.payload)

            if self._recorder is not None:
                raw_data = self._header_parser.build(msg.header.type, msg.header.length) + msg.payload
                self._recorder.record(
                    raw_data=raw_data,
                    src_ip=src_ip,
                    src_port=src_port,
                    dst_ip=dst_ip,
                    dst_port=dst_port,
                    message_type=msg.header.type,
                )

            if self._on_message is not None:
                self._on_message(key, msg, decoded)

            self._print_message(key, msg, decoded, output_format)

    def _print_message(
        self,
        conn: ConnectionKey,
        msg: ReassembledMessage,
        decoded: DecodeResult,
        output_format: str,
    ) -> None:
        ts = time.strftime("%H:%M:%S", time.localtime())

        if output_format == "json":
            output = {
                "timestamp": ts,
                "connection": str(conn),
                "header": {
                    "magic": f"0x{msg.header.magic:04X}",
                    "length": msg.header.length,
                    "type": f"0x{msg.header.type:04X}",
                    "name": self._decoder.get_message_name(msg.header.type),
                },
                "decode_type": decoded.decode_type,
                "data": decoded.data,
            }
            print(json.dumps(output, ensure_ascii=False, indent=2))
        else:
            msg_name = self._decoder.get_message_name(msg.header.type)
            print("─" * 70)
            print(
                f"[{ts}] {conn} | "
                f"Type: 0x{msg.header.type:04X} ({msg_name}) | "
                f"Length: {msg.header.length} bytes"
            )
            print(f"  Decode Format: {decoded.decode_type}")
            print(f"  Data: {json.dumps(decoded.data, ensure_ascii=False, indent=4)}")

    def print_summary(self) -> None:
        elapsed = time.time() - self._start_time
        print("\n" + "═" * 70)
        print("SUMMARY")
        print("═" * 70)
        print(f"Elapsed Time: {elapsed:.2f} seconds")
        print(f"Total Messages: {self._message_count}")
        print(f"Active Connections: {len(self._reassemblers)}")
        print("\nMessage Type Distribution:")
        for msg_type, count in sorted(self._stats.items()):
            name = self._decoder.get_message_name(msg_type)
            print(f"  0x{msg_type:04X} ({name}): {count}")

        total_skipped = sum(r.skipped_bytes for r in self._reassemblers.values())
        total_bad = sum(r.bad_frames for r in self._reassemblers.values())
        if total_skipped > 0 or total_bad > 0:
            print(f"\nError Stats:")
            print(f"  Skipped bytes: {total_skipped}")
            print(f"  Bad frames: {total_bad}")

        if self._recorder is not None and self._recorder.message_count > 0:
            stats = self._recorder.get_stats()
            print(f"\nRecording Stats:")
            print(f"  Recorded messages: {stats['message_count']}")
            print(f"  Recorded duration: {stats['duration']:.3f}s")

        print("═" * 70)


def _load_scapy():
    try:
        from scapy.all import rdpcap, TCP, IP

        return rdpcap, TCP, IP
    except ImportError:
        print(
            "Error: scapy is not installed. "
            "Please install it with: pip install scapy",
            file=sys.stderr,
        )
        sys.exit(1)


def process_pcap(
    file_path: str,
    session: SnifferSession,
    filter_ports: Optional[list[int]] = None,
    output_format: str = "text",
) -> None:
    rdpcap, TCP, IP = _load_scapy()

    print(f"Reading pcap file: {file_path}")
    packets = rdpcap(file_path)
    print(f"Loaded {len(packets)} packets")

    count = 0
    for pkt in packets:
        if IP in pkt and TCP in pkt:
            payload = bytes(pkt[TCP].payload)
            if not payload:
                continue

            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport

            if filter_ports and src_port not in filter_ports and dst_port not in filter_ports:
                continue

            session.process_tcp_data(
                src_ip=pkt[IP].src,
                src_port=src_port,
                dst_ip=pkt[IP].dst,
                dst_port=dst_port,
                data=payload,
                output_format=output_format,
            )
            count += 1

    print(f"\nProcessed {count} TCP packets with payload")


def _list_interfaces() -> list[tuple[int, str]]:
    try:
        from scapy.all import get_if_list, get_if_addr

        interfaces = []
        for i, iface in enumerate(get_if_list()):
            try:
                addr = get_if_addr(iface)
            except Exception:
                addr = "unknown"
            interfaces.append((i, f"{iface} ({addr})"))
        return interfaces
    except ImportError:
        print(
            "Error: scapy is not installed. "
            "Please install it with: pip install scapy",
            file=sys.stderr,
        )
        sys.exit(1)


def live_capture(
    session: SnifferSession,
    interface: Optional[str] = None,
    bpf_filter: str = "tcp",
    filter_ports: Optional[list[int]] = None,
    output_format: str = "text",
    count: int = 0,
) -> None:
    try:
        from scapy.all import sniff, TCP, IP
    except ImportError:
        print(
            "Error: scapy is not installed. "
            "Please install it with: pip install scapy",
            file=sys.stderr,
        )
        sys.exit(1)

    if interface is None:
        interfaces = _list_interfaces()
        print("Available interfaces:")
        for idx, desc in interfaces:
            print(f"  {idx}: {desc}")
        try:
            choice = int(input("\nSelect interface number: "))
            if 0 <= choice < len(interfaces):
                interface = interfaces[choice][1].split(" ")[0]
            else:
                print("Invalid choice")
                sys.exit(1)
        except ValueError:
            print("Invalid input")
            sys.exit(1)

    print(f"Capturing on interface: {interface}")
    print(f"BPF filter: {bpf_filter}")
    print("Press Ctrl+C to stop...")
    print()

    def packet_handler(pkt):
        if IP in pkt and TCP in pkt:
            payload = bytes(pkt[TCP].payload)
            if not payload:
                return

            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport

            if filter_ports and src_port not in filter_ports and dst_port not in filter_ports:
                return

            session.process_tcp_data(
                src_ip=pkt[IP].src,
                src_port=src_port,
                dst_ip=pkt[IP].dst,
                dst_port=dst_port,
                data=payload,
                output_format=output_format,
            )

    try:
        sniff(
            iface=interface,
            filter=bpf_filter,
            prn=packet_handler,
            count=count,
        )
    except KeyboardInterrupt:
        print("\n\nCapture stopped by user")


def do_replay(args) -> int:
    try:
        recorder = Recorder.load(args.replay)
    except FileNotFoundError:
        print(f"Error: Recording file not found: {args.replay}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in recording file: {e}", file=sys.stderr)
        return 1

    session = recorder.session
    messages = session.messages

    if not messages:
        print("No messages in recording file")
        return 1

    if not args.target:
        print(
            "Error: --target is required for replay mode "
            "(e.g. --target 127.0.0.1:8080)",
            file=sys.stderr,
        )
        return 1

    parts = args.target.rsplit(":", 1)
    if len(parts) != 2:
        print(f"Error: Invalid target format: {args.target}", file=sys.stderr)
        return 1
    target_host, target_port = parts[0], int(parts[1])

    filter_types = None
    if args.filter_type:
        filter_types = args.filter_type

    print("=" * 60)
    print("  proto-sniffer Traffic Replay")
    print("=" * 60)
    print(f"  Recording:   {args.replay}")
    print(f"  Messages:    {len(messages)}")
    print(f"  Target:      {target_host}:{target_port}")
    print(f"  Speed:       {args.speed}x")
    print(f"  Loop:        {args.loop}")
    if filter_types:
        print(f"  Filter:      {[hex(t) for t in filter_types]}")
    print("=" * 60)
    print()

    sender = ReplaySender(
        target_host=target_host,
        target_port=target_port,
        speed=args.speed,
        loop=args.loop,
        reconnect=not args.no_reconnect,
    )

    try:
        sender.replay(messages, filter_types=filter_types)
    except KeyboardInterrupt:
        print("\nReplay interrupted")
        sender.stop()

    sender.print_stats()
    return 0


def do_gen_script(args) -> int:
    try:
        recorder = Recorder.load(args.replay)
    except FileNotFoundError:
        print(f"Error: Recording file not found: {args.replay}", file=sys.stderr)
        return 1
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in recording file: {e}", file=sys.stderr)
        return 1

    output_path = args.gen_script
    recorder.generate_script(output_path)
    print(f"Generated replay script: {output_path}")
    print(f"  Messages embedded: {recorder.message_count}")
    print(f"\nUsage:")
    print(f"  python {output_path} --target 127.0.0.1:8080")
    print(f"  python {output_path} --target 127.0.0.1:8080 --speed 2.0 --loop")
    print(f"  python {output_path} --target 127.0.0.1:8080 --filter-type 0x0001")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="proto-sniffer",
        description="Custom binary game protocol sniffer, analyzer, and replay tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=BANNER,
    )

    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "-r", "--read",
        metavar="PCAP_FILE",
        help="Read packets from a pcap file",
    )
    mode_group.add_argument(
        "-i", "--interface",
        metavar="INTERFACE",
        nargs="?",
        const="",
        help="Live capture from network interface (list if no value given)",
    )
    mode_group.add_argument(
        "--replay",
        metavar="RECORD_FILE",
        help="Replay a recorded session from a JSON file",
    )
    mode_group.add_argument(
        "--gen-script",
        metavar="OUTPUT_SCRIPT",
        help="Generate a standalone replay script from a recording (use with --replay)",
    )

    parser.add_argument(
        "-p", "--port",
        type=int,
        action="append",
        metavar="PORT",
        help="Filter by TCP port (can be specified multiple times)",
    )

    parser.add_argument(
        "-f", "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=0,
        help="Number of packets to capture (0 = infinite, default: 0)",
    )

    parser.add_argument(
        "--bpf",
        default="tcp",
        help="BPF filter for live capture (default: 'tcp')",
    )

    parser.add_argument(
        "--magic",
        type=lambda x: int(x, 0),
        default=0x5A5A,
        help="Protocol magic number (default: 0x5A5A)",
    )

    parser.add_argument(
        "--record",
        metavar="RECORD_FILE",
        help="Record captured messages to a JSON file for later replay",
    )

    parser.add_argument(
        "--target",
        metavar="IP:PORT",
        help="Target address for replay mode (e.g. 127.0.0.1:8080)",
    )

    parser.add_argument(
        "--speed",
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
        "--no-reconnect",
        action="store_true",
        help="Disable auto-reconnect on replay send errors",
    )

    return parser


def register_example_decoders(decoder: PayloadDecoder) -> None:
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

    def decode_chat(payload: bytes) -> dict:
        channel_id = int.from_bytes(payload[:4], "little")
        message = payload[4:].decode("utf-8")
        return {"channel_id": channel_id, "message": message}

    decoder.register_custom(0x0001, decode_login, "CS_LOGIN")
    decoder.register_custom(0x0002, lambda p: {"result": int.from_bytes(p[:2], "little")}, "SC_LOGIN_ACK")
    decoder.register_custom(0x0010, decode_chat, "CS_CHAT")
    decoder.register_tlv(0x0100, name="SC_PLAYER_INFO")
    decoder.register_tlv(0x0200, name="CS_MOVE")


def main(argv: Optional[list[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    print(BANNER)

    if args.gen_script:
        if not args.replay:
            print(
                "Error: --gen-script requires --replay to specify the recording file",
                file=sys.stderr,
            )
            return 1
        return do_gen_script(args)

    if args.replay:
        return do_replay(args)

    header_parser = HeaderParser(magic=args.magic)
    decoder = PayloadDecoder()
    register_example_decoders(decoder)

    recorder = None
    if args.record:
        recorder = Recorder(magic=args.magic, source_info=f"CLI capture")
        print(f"Recording enabled: {args.record}")
        print()

    session = SnifferSession(
        header_parser=header_parser,
        decoder=decoder,
        recorder=recorder,
    )

    try:
        if args.read:
            process_pcap(
                args.read,
                session,
                filter_ports=args.port,
                output_format=args.format,
            )
        elif args.interface is not None:
            if args.interface == "":
                interfaces = _list_interfaces()
                print("Available interfaces:")
                for idx, desc in interfaces:
                    print(f"  {idx}: {desc}")
                return 0

            live_capture(
                session,
                interface=args.interface,
                bpf_filter=args.bpf,
                filter_ports=args.port,
                output_format=args.format,
                count=args.count,
            )
    except FileNotFoundError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    except Exception as e:
        print(f"Error: {e}", file=sys.stderr)
        import traceback

        traceback.print_exc()
        return 1

    if recorder is not None and recorder.message_count > 0:
        recorder.save(args.record)
        print(f"\nRecorded {recorder.message_count} messages to {args.record}")
        print(f"Generate standalone script with:")
        print(f"  python proto_sniffer.py --replay {args.record} --gen-script replay_script.py")

    session.print_summary()
    return 0


if __name__ == "__main__":
    sys.exit(main())

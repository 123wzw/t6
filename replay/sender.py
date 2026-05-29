import logging
import socket
import sys
import time
import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .recorder import RecordedMessage, Recorder, RecordSession


logger = logging.getLogger(__name__)


@dataclass
class ReplayStats:
    sent_count: int = 0
    error_count: int = 0
    total_bytes: int = 0
    start_time: float = 0.0
    end_time: float = 0.0
    reconnections: int = 0
    type_stats: Dict[int, int] = field(default_factory=dict)

    @property
    def elapsed(self) -> float:
        if self.end_time > 0 and self.start_time > 0:
            return self.end_time - self.start_time
        return 0.0

    @property
    def throughput(self) -> float:
        e = self.elapsed
        if e > 0:
            return self.total_bytes / e
        return 0.0


class ReplaySender:
    def __init__(
        self,
        target_host: str,
        target_port: int,
        speed: float = 1.0,
        loop: bool = False,
        reconnect: bool = True,
        connection_timeout: float = 10.0,
    ):
        self._target_host = target_host
        self._target_port = target_port
        self._speed = max(0.01, speed)
        self._loop = loop
        self._reconnect = reconnect
        self._connection_timeout = connection_timeout
        self._stats = ReplayStats()
        self._stop_event = threading.Event()
        self._sock: Optional[socket.socket] = None
        self._lock = threading.Lock()

    @property
    def stats(self) -> ReplayStats:
        return self._stats

    @property
    def target(self) -> Tuple[str, int]:
        return (self._target_host, self._target_port)

    def stop(self):
        self._stop_event.set()

    def replay(
        self,
        messages: List[RecordedMessage],
        filter_types: Optional[List[int]] = None,
        on_sent: Optional[callable] = None,
    ) -> ReplayStats:
        if filter_types is not None:
            messages = [m for m in messages if m.message_type in filter_types]
            if not messages:
                logger.warning("No messages match filter criteria")
                return self._stats

        self._stats = ReplayStats()
        self._stop_event.clear()

        if not self._connect():
            return self._stats

        self._stats.start_time = time.time()

        try:
            iteration = 0
            while not self._stop_event.is_set() and (self._loop or iteration == 0):
                iteration += 1
                if self._loop:
                    logger.info(f"Starting iteration {iteration}")

                self._replay_one_iteration(messages, on_sent)

                if self._loop and not self._stop_event.is_set():
                    logger.info("Iteration complete, restarting...")
        except KeyboardInterrupt:
            logger.info("Replay interrupted")
        finally:
            self._disconnect()
            self._stats.end_time = time.time()

        return self._stats

    def _replay_one_iteration(
        self,
        messages: List[RecordedMessage],
        on_sent: Optional[callable] = None,
    ):
        prev_ts: Optional[float] = None

        for msg in messages:
            if self._stop_event.is_set():
                break

            if prev_ts is not None:
                delay = (msg.timestamp - prev_ts) / self._speed
                if delay > 0:
                    if self._stop_event.wait(timeout=delay):
                        break
            prev_ts = msg.timestamp

            success = self._send_message(msg)
            if success:
                self._stats.type_stats[msg.message_type] = (
                    self._stats.type_stats.get(msg.message_type, 0) + 1
                )
                if on_sent:
                    on_sent(msg)

    def _connect(self) -> bool:
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(self._connection_timeout)
            self._sock.connect((self._target_host, self._target_port))
            logger.info(f"Connected to {self._target_host}:{self._target_port}")
            return True
        except Exception as e:
            logger.error(f"Connection failed: {e}")
            self._sock = None
            return False

    def _disconnect(self):
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None

    def _reconnect(self) -> bool:
        self._disconnect()
        self._stats.reconnections += 1
        logger.info("Attempting to reconnect...")
        time.sleep(0.5)
        return self._connect()

    def _send_message(self, msg: RecordedMessage) -> bool:
        with self._lock:
            if self._sock is None:
                return False

            try:
                self._sock.sendall(msg.raw_data)
                self._stats.sent_count += 1
                self._stats.total_bytes += len(msg.raw_data)
                logger.debug(
                    f"Sent {len(msg.raw_data)} bytes, "
                    f"type=0x{msg.message_type:04X}"
                )
                return True
            except ConnectionResetError:
                logger.warning("Connection reset by peer")
                self._stats.error_count += 1
                if self._reconnect:
                    return self._reconnect()
                return False
            except BrokenPipeError:
                logger.warning("Broken pipe")
                self._stats.error_count += 1
                if self._reconnect:
                    return self._reconnect()
                return False
            except OSError as e:
                logger.error(f"Send error: {e}")
                self._stats.error_count += 1
                if self._reconnect:
                    return self._reconnect()
                return False

    def print_stats(self):
        print("\n" + "=" * 60)
        print("  Replay Summary")
        print("=" * 60)
        print(f"  Target:       {self._target_host}:{self._target_port}")
        print(f"  Speed:        {self._speed}x")
        print(f"  Elapsed:      {self._stats.elapsed:.2f}s")
        print(f"  Sent:         {self._stats.sent_count} messages")
        print(f"  Errors:       {self._stats.error_count}")
        print(f"  Reconnects:   {self._stats.reconnections}")
        print(f"  Total Bytes:  {self._stats.total_bytes}")
        if self._stats.elapsed > 0:
            print(f"  Throughput:   {self._stats.throughput:.1f} bytes/s")

        if self._stats.type_stats:
            print("\n  Message Type Distribution:")
            for msg_type, count in sorted(self._stats.type_stats.items()):
                print(f"    0x{msg_type:04X}: {count}")

        print("=" * 60)

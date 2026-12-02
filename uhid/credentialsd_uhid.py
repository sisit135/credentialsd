#!/usr/bin/python3
# SPDX-License-Identifier: LGPL-3.0-only
"""Opt-in PC/SC -> CTAPHID frontend for credentialsd. No WebAuthn JSON shim.

Only transport metadata in authenticatorGetInfo is adapted. Signed data, PIN
protocols, credential IDs and all other CTAP payloads pass through unchanged.
The protocol engine is independent of the kernel/PCSC for deterministic tests.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import errno
import fcntl
import logging
import os
import queue
import secrets
import select
import signal
import socket
import struct
import threading
import time
from typing import Callable

LOG = logging.getLogger("credentialsd-uhid")
BROADCAST = 0xFFFFFFFF
MAX_MESSAGE = 57 + 128 * 59  # 7609, 64-byte reports, 7-bit continuation sequence
PING, INIT, CBOR, CANCEL, KEEPALIVE, ERROR = 1, 6, 16, 17, 59, 63
INVALID_COMMAND, INVALID_LENGTH, INVALID_SEQUENCE = 1, 3, 4
MESSAGE_TIMEOUT, CHANNEL_BUSY, INVALID_CHANNEL = 5, 6, 11
CTAP_OTHER, CTAP_CANCELLED = 0x7F, 0x2D
SERIAL = "credentialsd-pcsc"
NAME = "credentialsd PCSC FIDO Bridge"
VID, PID = 0xFFFF, 0xC0D1  # local virtual identity; no claim of a USB allocation


def frame(cid: int, command: int, data: bytes) -> list[bytes]:
    if len(data) > MAX_MESSAGE:
        raise ValueError("CTAPHID payload exceeds 7609 bytes")
    reports = [struct.pack(">IBH", cid, command | 0x80, len(data)) + data[:57]]
    rest = data[57:]
    for seq in range((len(rest) + 58) // 59):
        reports.append(struct.pack(">IB", cid, seq) + rest[seq * 59:(seq + 1) * 59])
    return [packet.ljust(64, b"\0") for packet in reports]


@dataclass
class Partial:
    command: int
    length: int
    data: bytearray
    updated: float
    sequence: int = 0


@dataclass
class Operation:
    cid: int
    data: bytes
    started: float
    cancel: threading.Event = field(default_factory=threading.Event)
    suppress: bool = False
    keepalive: int = 1
    last_keepalive: float = 0


class HidEngine:
    """Single physical authenticator, bounded CIDs, one transaction at a time.

    All state and output are owned by the poll thread. Workers can only enqueue
    results. INIT resynchronisation suppresses stale responses; CANCEL has no
    HID reply and is delivered to the in-flight NFC operation's cancellation
    event. A second caller cannot steal a fragmented or in-flight operation.
    """

    def __init__(self, backend, send: Callable[[bytes], None], *,
                 clock=time.monotonic, timeout=120.0, pin_channel=False):
        self.backend, self.send, self.clock = backend, send, clock
        self.timeout = timeout
        self.channels: dict[int, float] = {}
        self.partial: dict[int, Partial] = {}
        self.active: Operation | None = None
        self.results = queue.SimpleQueue()
        self.failed = False
        self.pin_channel = pin_channel
        self.owner = None

    def emit(self, cid, command, data):
        for report in frame(cid, command, data):
            self.send(report)

    def error(self, cid, code):
        self.emit(cid, ERROR, bytes([code]))

    def receive(self, report: bytes):
        # UHID_OUTPUT normally omits the report-ID byte. Some paths include 0.
        if len(report) == 65 and report[0] == 0:
            report = report[1:]
        if len(report) != 64:
            return
        cid, tag = struct.unpack_from(">IB", report)
        now = self.clock()
        self.expire(now)
        if tag & 0x80:
            command = tag & 0x7F
            length = struct.unpack_from(">H", report, 5)[0]
            if command == INIT:
                if length != 8:
                    self.error(cid, INVALID_LENGTH)
                    return
                self.initialize(cid, report[7:15], now)
                return
        else:
            command, length = None, 0

        if cid in (0, BROADCAST) or cid not in self.channels:
            self.error(cid, INVALID_CHANNEL)
            return
        self.channels[cid] = now
        if command == CANCEL:
            if length:
                self.error(cid, INVALID_LENGTH)
                return
            # Cancellation is only valid for an in-flight CBOR transaction.
            if self.active and self.active.cid == cid:
                self.active.cancel.set()
            return
        owner = self.active.cid if self.active else next(iter(self.partial), None)
        if owner is not None and (owner != cid or self.active is not None):
            self.error(cid, CHANNEL_BUSY)
            return

        if command is not None:
            if command not in (PING, CBOR):
                self.error(cid, INVALID_COMMAND)
                return
            if length > MAX_MESSAGE or (command == CBOR and length == 0):
                self.error(cid, INVALID_LENGTH)
                return
            if cid in self.partial:
                self.error(cid, INVALID_SEQUENCE)
                del self.partial[cid]
                return
            self.partial[cid] = Partial(command, length,
                                        bytearray(report[7:7 + min(57, length)]), now)
        else:
            partial = self.partial.get(cid)
            if partial is None or tag != partial.sequence:
                self.partial.pop(cid, None)
                self.error(cid, INVALID_SEQUENCE)
                return
            partial.sequence += 1
            partial.updated = now
            remaining = partial.length - len(partial.data)
            partial.data.extend(report[5:5 + min(59, remaining)])

        partial = self.partial[cid]
        if len(partial.data) == partial.length:
            del self.partial[cid]
            data = bytes(partial.data)
            if partial.command == PING:
                self.emit(cid, PING, data)
            else:
                # A hybrid tunnel is one authenticator session. Bind stateful
                # commands to one CID; discovery GetInfo remains available.
                if self.pin_channel and data != b"\x04":
                    if self.owner is not None and self.owner != cid:
                        self.error(cid, CHANNEL_BUSY)
                        return
                    self.owner = cid
                operation = Operation(cid, data, now)
                self.active = operation
                threading.Thread(target=self.run_operation, args=(operation,),
                                 daemon=True, name="ctap-backend").start()

    def initialize(self, cid, nonce, now):
        if cid == 0 or (cid != BROADCAST and cid not in self.channels):
            self.error(cid, INVALID_CHANNEL)
            return
        if cid == BROADCAST:
            if len(self.channels) >= 32:
                candidates = [channel for channel, last in self.channels.items()
                              if now - last >= 3 and channel not in self.partial
                              and (not self.active or channel != self.active.cid)]
                if not candidates:
                    self.error(cid, CHANNEL_BUSY)
                    return
                self.forget_channel(min(candidates, key=self.channels.get))
            assigned = secrets.randbelow(0xFFFFFFFE) + 1
            while assigned in self.channels:
                assigned = secrets.randbelow(0xFFFFFFFE) + 1
        else:
            assigned = cid
            if not self.active:
                self.reset_backend_channel(cid)
            self.partial.pop(cid, None)
            if self.active and self.active.cid == cid:
                self.active.cancel.set()
                self.active.suppress = True
        self.channels[assigned] = now
        # CTAPHID protocol=2; firmware=0.3.1; CBOR + NMSG, no fake WINK/LOCK.
        self.emit(cid, INIT, nonce + struct.pack(">I", assigned) + b"\x02\x00\x03\x01\x0c")

    def run_operation(self, operation):
        def keepalive(status):
            self.results.put((operation, KEEPALIVE, bytes([int(status)])))

        try:
            channel_call = getattr(self.backend, "call_channel", None)
            if channel_call:
                result = channel_call(operation.cid, operation.data, operation.cancel, keepalive)
            else:
                result = self.backend.call(operation.data, operation.cancel, keepalive)
            if not result or len(result) > MAX_MESSAGE:
                raise ValueError("invalid backend response length")
            failed = False
        except Exception:
            # Payloads/PINs/reader names are intentionally not logged.
            LOG.warning("Backend operation failed; removing virtual authenticator")
            result, failed = bytes([CTAP_OTHER]), True
        if operation.cancel.is_set():
            result = bytes([CTAP_CANCELLED])
        self.results.put((operation, CBOR, (result, failed)))

    def reset_backend_channel(self, cid):
        reset = getattr(self.backend, "reset_channel", None)
        if reset:
            reset(cid)

    def forget_channel(self, cid):
        del self.channels[cid]
        if not self.active:
            self.reset_backend_channel(cid)

    def expire(self, now):
        for cid, partial in list(self.partial.items()):
            if now - partial.updated >= 3.0:
                del self.partial[cid]
                self.error(cid, MESSAGE_TIMEOUT)
        busy_cid = self.active.cid if self.active else None
        for cid, last in list(self.channels.items()):
            if cid != busy_cid and cid not in self.partial and now - last >= 300:
                self.forget_channel(cid)

    def poll(self):
        now = self.clock()
        self.expire(now)
        while not self.results.empty():
            operation, command, result = self.results.get()
            if self.active is not operation:
                continue
            if command == CBOR:
                data, failed = result
                # CANCEL/INIT may arrive after the worker queued its response.
                # Recheck at delivery and retire stateful hybrid sessions too.
                if operation.cancel.is_set():
                    data = bytes([CTAP_CANCELLED])
                    self.reset_backend_channel(operation.cid)
                    failed |= self.pin_channel
                self.active = None
                self.channels[operation.cid] = now
                self.failed |= failed
                if not operation.suppress:
                    self.emit(operation.cid, CBOR, data)
            else:
                operation.keepalive = result[0]
        if self.active:
            elapsed = now - self.active.started
            if not self.active.suppress and now - self.active.last_keepalive >= 0.1:
                self.emit(self.active.cid, KEEPALIVE, bytes([self.active.keepalive]))
                self.active.last_keepalive = now
            if elapsed >= self.timeout:
                self.active.cancel.set()
            if elapsed >= self.timeout + 5:
                # A blocked driver must not be followed by a concurrent PCSC call.
                # Terminate the service process, close UHID and let systemd restart.
                raise TimeoutError("Backend did not finish after cancellation")


# Linux uapi linux/uhid.h: packed structs, native byte order, no native padding.
# sizeof(uhid_event) = 4 + sizeof(uhid_create2_req) = 4380.
EVENT_SIZE = 4380
DESTROY, OUTPUT, GET_REPORT, GET_REPORT_REPLY = 1, 6, 9, 10
CREATE2, INPUT2, SET_REPORT, SET_REPORT_REPLY = 11, 12, 13, 14
REPORT_DESCRIPTOR = bytes.fromhex(
    "06d0f10901a1010920150026ff00750895408102"
    "0921150026ff00750895409102c0")


def create_event(name=NAME, serial=SERIAL, product=PID):
    header = struct.pack("=128s64s64sHHIIII", name.encode(), b"credentialsd/bridge",
                         serial.encode(), len(REPORT_DESCRIPTOR), 3, VID, product, 1, 0)
    return struct.pack("=I", CREATE2) + header + REPORT_DESCRIPTOR


class Uhid:
    def __init__(self, path="/dev/uhid", *, fd=None, name=NAME, serial=SERIAL, product=PID):
        # An already-open fd allows the hybrid launcher to drop root before
        # loading dependencies, opening Bluetooth, or contacting the phone.
        self.fd = fd if fd is not None else os.open(
            path, os.O_RDWR | os.O_CLOEXEC | os.O_NONBLOCK)
        try:
            self.write(create_event(name, serial, product))
        except BaseException:
            os.close(self.fd)
            raise

    def write(self, event):
        # Kernel accepts short writes of complete events and zero-extends them.
        while True:
            try:
                if os.write(self.fd, event) != len(event):
                    raise OSError("short UHID write")
                return
            except BlockingIOError:
                if not select.select([], [self.fd], [], 1)[1]:
                    raise TimeoutError("UHID write timed out")

    def send(self, report):
        if len(report) != 64:
            raise ValueError("invalid HID report length")
        self.write(struct.pack("=IH", INPUT2, len(report)) + report)

    def receive(self, timeout=0.05):
        if not select.select([self.fd], [], [], timeout)[0]:
            return None
        event = os.read(self.fd, EVENT_SIZE)
        if not event:
            raise OSError("UHID closed")
        event = event.ljust(EVENT_SIZE, b"\0")
        kind = struct.unpack_from("=I", event)[0]
        if kind == OUTPUT:
            size = struct.unpack_from("=H", event, 4100)[0]
            report_type = event[4102]
            if size <= 4096 and report_type == 1:
                return event[4:4 + size]
        elif kind == GET_REPORT:
            request_id = struct.unpack_from("=I", event, 4)[0]
            self.write(struct.pack("=IIHH", GET_REPORT_REPLY, request_id,
                                   errno.EOPNOTSUPP, 0))
        elif kind == SET_REPORT:
            request_id = struct.unpack_from("=I", event, 4)[0]
            self.write(struct.pack("=IIH", SET_REPORT_REPLY, request_id,
                                   errno.EOPNOTSUPP))
        return None

    def close(self):
        try:
            self.write(struct.pack("=I", DESTROY))
        finally:
            os.close(self.fd)


def adapt_get_info(response: bytes) -> bytes:
    from fido2 import cbor
    if not response or response[0] != 0:
        return response
    info = cbor.decode(response[1:])
    info[9] = ["usb"]  # Browser must save the virtual transport, not "nfc".
    info[5] = min(info.get(5, 1024), MAX_MESSAGE)
    info[1] = [version for version in info[1] if version != "U2F_V2"]
    return b"\0" + cbor.encode(info)


class PcscBackend:
    def __init__(self, device):
        self.device = device
        self.next_probe = time.monotonic() + 0.5

    def call(self, data, cancel, keepalive):
        from fido2.hid import CTAPHID
        response = self.device.call(CTAPHID.CBOR, data, cancel, keepalive)
        return adapt_get_info(response) if data == b"\x04" else response

    def present(self):
        now = time.monotonic()
        if now < self.next_probe:
            return True
        self.next_probe = now + 0.5
        try:
            return bool(self.device.get_atr())
        except Exception:
            return False

    def close(self):
        self.device.close()


def discover(reader_filter):
    from fido2.hid import CAPABILITY
    from fido2.pcsc import CtapPcscDevice
    for device in CtapPcscDevice.list_devices(reader_filter):
        if device.capabilities & CAPABILITY.CBOR:
            return PcscBackend(device)
        device.close()
    return None


def notify_systemd(message):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notification:
            notification.sendto(message.encode("ascii"), address)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reader", default="", help="case-sensitive PC/SC reader name substring")
    parser.add_argument("--timeout", type=float, default=120,
                        help="cancel PC/SC command after this many seconds (default: 120)")
    parser.add_argument("--lock-file", default="/run/credentialsd-uhid/bridge.lock")
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        parser.error("--timeout must be between 1 and 600 seconds")
    logging.basicConfig(level=logging.INFO, format="%(name)s: %(message)s")
    # Keep dependency traffic logging disabled: it can contain sensitive data.
    logging.getLogger("fido2").setLevel(logging.WARNING)
    logging.getLogger("smartcard").setLevel(logging.WARNING)
    from fido2.pcsc import CtapPcscDevice  # noqa: F401; fail before exposing a device
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
    # systemd creates this directory. Manual invocations must create it too.
    with open(args.lock_file, "a", encoding="ascii") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            parser.exit(1, "another credentialsd-uhid instance owns the reader\n")
        # Check permissions once; never expose an always-present ghost key.
        fd = os.open("/dev/uhid", os.O_RDWR | os.O_CLOEXEC)
        os.close(fd)
        notify_systemd("READY=1")
        while not stopped.is_set():
            notify_systemd("WATCHDOG=1")
            try:
                backend = discover(args.reader)
            except Exception:
                LOG.warning("PC/SC unavailable; retrying")
                stopped.wait(2)
                continue
            if backend is None:
                stopped.wait(0.5)
                continue
            device = None
            engine = None
            try:
                device = Uhid()
                engine = HidEngine(backend, device.send, timeout=args.timeout)
                LOG.info("FIDO2 card connected; virtual security key created")
                while not stopped.is_set():
                    notify_systemd("WATCHDOG=1")
                    report = device.receive()
                    if report is not None:
                        engine.receive(report)
                    engine.poll()
                    if engine.failed or (engine.active is None and not backend.present()):
                        break
            finally:
                if engine and engine.active:
                    engine.active.cancel.set()
                if device:
                    device.close()
                # No concurrent close()/transmit(). On an unfinished operation,
                # process teardown releases PCSC after the daemon worker exits.
                if not engine or engine.active is None:
                    backend.close()
                LOG.info("Virtual security key removed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

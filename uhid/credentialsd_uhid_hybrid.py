#!/usr/bin/python3 -I
# SPDX-License-Identifier: LGPL-3.0-only
"""Expose credentialsd's original phone/hybrid backend as a virtual FIDO2 key.

Run in a terminal: credentialsd-uhid-hybrid [--hint create] [--ble-local].
The active desktop session opens /dev/uhid using its udev access grant.
"""
from __future__ import annotations

# Only standard-library modules may be imported before drop_privileges(). The
# isolated shebang ignores PYTHONPATH, user site-packages and the working dir.
import argparse
import fcntl
import logging
import os
import pwd
import resource
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time

MAX_MESSAGE = 7609
LOG = logging.getLogger("credentialsd-hybrid")


def drop_privileges():
    uid = os.getuid()
    if os.geteuid() == 0:
        uid = int(os.environ.get("SUDO_UID", "0"))
        if uid <= 0:
            raise RuntimeError("run with sudo from your desktop user, not a root shell")
    account = pwd.getpwuid(uid)
    if os.geteuid() == 0:
        os.initgroups(account.pw_name, account.pw_gid)
        os.setresgid(account.pw_gid, account.pw_gid, account.pw_gid)
        os.setresuid(uid, uid, uid)
    if os.geteuid() == 0 or os.getuid() != uid:
        raise RuntimeError("could not drop root privileges")
    os.environ.clear()
    os.environ.update(HOME=account.pw_dir, USER=account.pw_name,
                      LOGNAME=account.pw_name, PATH="/usr/bin:/bin", LANG="C.UTF-8")
    runtime = f"/run/user/{uid}"
    info = os.stat(runtime)
    if info.st_uid != uid or not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077:
        raise RuntimeError("a private desktop runtime directory is required")
    os.environ.update(XDG_RUNTIME_DIR=runtime,
                      DBUS_SESSION_BUS_ADDRESS=f"unix:path={runtime}/bus")
    os.chdir(account.pw_dir)
    return runtime


class HybridBackend:
    """Bounded private socket transport; testable without BLE or /dev/uhid."""
    def __init__(self, sock, process=None):
        self.sock = sock
        sock.setblocking(False)
        self.process = process
        self.buffer = bytearray()
        self.info = None
        self.dead = False

    def send(self, tag, data=b""):
        if len(data) > MAX_MESSAGE:
            raise ValueError("oversized bridge frame")
        wire = memoryview(struct.pack(">I", len(data) + 1) + tag + data)
        deadline = time.monotonic() + 2
        while wire:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([], [self.sock], [], remaining)[1]:
                raise TimeoutError("backend not reading")
            try:
                count = self.sock.send(wire)
            except BlockingIOError:
                continue
            if not count:
                raise EOFError("backend closed")
            wire = wire[count:]

    def receive(self, wait=0.05):
        deadline = time.monotonic() + wait
        while True:
            if len(self.buffer) >= 4:
                size = struct.unpack_from(">I", self.buffer)[0]
                if not 1 <= size <= MAX_MESSAGE + 1:
                    raise ValueError("invalid backend frame size")
                if len(self.buffer) >= size + 4:
                    data = bytes(self.buffer[4:4 + size])
                    del self.buffer[:4 + size]
                    return data[:1], data[1:]
            remaining = max(0, deadline - time.monotonic())
            if not select.select([self.sock], [], [], remaining)[0]:
                return None
            chunk = self.sock.recv(4096)
            if not chunk:
                self.dead = True
                raise EOFError("phone/backend disconnected")
            self.buffer.extend(chunk)

    def connect(self, show_qr, stopped, budget=125):
        from credentialsd_uhid import adapt_get_info
        deadline = time.monotonic() + budget
        saw_qr = False
        while not stopped.is_set() and time.monotonic() < deadline:
            event = self.receive()
            if event is None:
                continue
            tag, data = event
            if tag == b"Q" and not saw_qr:
                qr = data.decode("ascii")
                if not qr.startswith("FIDO:/"):
                    raise ValueError("invalid QR response")
                show_qr(qr)
                saw_qr = True
            elif tag == b"I" and saw_qr and data[:1] == b"\0":
                # Validate and adapt ONLY the phone's real discovery metadata.
                self.info = adapt_get_info(data)
                return
            else:
                raise ValueError("unexpected handshake frame")
        raise TimeoutError("phone connection cancelled or timed out")

    def call(self, data, cancel, keepalive):
        if self.dead:
            raise EOFError("hybrid session ended")
        if data == b"\x04":
            return self.info
        # Hybrid authenticators do not support silent USB preflight probes.
        # Reject honestly rather than prompting or inventing credential absence.
        if data[:1] == b"\x02":
            from fido2 import cbor
            try:
                options = cbor.decode(data[1:]).get(5, {})
            except (ValueError, TypeError, AttributeError, IndexError):
                return b"\x12"  # CTAP2_ERR_INVALID_CBOR
            if isinstance(options, dict) and options.get("up") is False:
                return b"\x2c"  # CTAP2_ERR_INVALID_OPTION
        if cancel.is_set():
            # Closing the socket tears down the phone connection as well.
            self.dead = True
            self.sock.shutdown(socket.SHUT_RDWR)
            return b"\x2d"
        self.send(b"C", data)
        deadline = time.monotonic() + 125
        sent_cancel = False
        keepalive(1)  # processing; do not invent a phone UP/UV status
        while time.monotonic() < deadline:
            if cancel.is_set() and not sent_cancel:
                self.send(b"X")
                sent_cancel = True
                deadline = min(deadline, time.monotonic() + 3)
            try:
                event = self.receive()
            except EOFError:
                if sent_cancel:
                    return b"\x2d"
                raise
            if event is None:
                continue
            tag, response = event
            if tag != b"R" or not response:
                raise ValueError("unexpected CTAP response")
            if sent_cancel:
                self.dead = True
                # Even a response that raced CANCEL must not keep this session.
                self.sock.shutdown(socket.SHUT_RDWR)
                return b"\x2d"
            return response
        self.dead = True
        self.sock.shutdown(socket.SHUT_RDWR)
        raise TimeoutError("hybrid command timed out")

    def present(self):
        if self.dead or (self.process is not None and self.process.poll() is not None):
            return False
        if select.select([self.sock], [], [], 0)[0]:
            # No unsolicited data is valid after the handshake while idle.
            return False
        return True

    def close(self):
        self.dead = True
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        if self.process is not None:
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.terminate()
                try:
                    self.process.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait()


def show_qr(value):
    import qrcode
    print("Scan this QR code with your phone. Bluetooth must be enabled.", file=sys.stderr)
    qr = qrcode.QRCode(border=4)
    qr.add_data(value)
    qr.make(fit=True)
    qr.print_ascii(out=sys.stderr, invert=True)


def open_phone(hint):
    parent, child = socket.socketpair()
    try:
        process = subprocess.Popen(
            ["/usr/bin/credentialsd", "--uhid-hybrid", str(child.fileno()), hint],
            pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
        )
    except BaseException:
        parent.close()
        raise
    finally:
        child.close()
    return HybridBackend(parent, process)


def run_session(fd, hint, display_qr, status, stopped):
    from credentialsd_uhid import HidEngine, Uhid

    backend = device = None
    try:
        backend = open_phone(hint)
        LOG.info("Hybrid backend started. Waiting for phone pairing.")
        backend.connect(display_qr, stopped)
        if stopped.is_set():
            return
        LOG.info("Phone connected and authenticator capabilities received.")
        device = Uhid(fd=os.dup(fd), name="credentialsd Hybrid FIDO Bridge",
                      serial="credentialsd-hybrid", product=0xC0D2)
        engine = HidEngine(backend, device.send, pin_channel=True)
        status("Phone connected. Choose USB security key in your browser.")
        LOG.info("Virtual USB FIDO authenticator created. Waiting for CTAPHID INIT.")
        initialized = False
        busy = False
        while not stopped.is_set():
            report = device.receive()
            if report is not None:
                engine.receive(report)
                if not initialized and engine.channels:
                    initialized = True
                    LOG.info("Received CTAPHID INIT from a local HID client.")
            engine.poll()
            active = engine.active is not None
            if engine.failed or (not active and not backend.present()):
                break
            if busy != active:
                busy = active
                status("Follow the prompt on your phone." if busy else
                       "Phone connected. Choose USB security key in your browser.")
    finally:
        LOG.info("Hybrid session ended.")
        try:
            if device is not None:
                device.close()
        finally:
            if backend is not None:
                backend.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hint", choices=("get", "create"), default="get")
    parser.add_argument("--verbose", action="store_true", help="log session milestones to stderr")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--browser", action="store_true", help="wait for requests from HID clients")
    modes.add_argument("--gui", action="store_true", help="show a Qt pairing dialog")
    parser.add_argument("--ble-local", action="store_true",
                        help="enable original CTAP 2.3 BLE transport, with tunnel fallback")
    args = parser.parse_args()
    if not (args.gui or args.browser) and not sys.stderr.isatty():
        parser.error("run in a terminal or use --gui")
    display = {name: os.environ[name] for name in
               ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY") if name in os.environ}
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    stopped = threading.Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stopped.set())
    fd = os.open("/dev/uhid", os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)
    lock_fd = None
    try:
        runtime = drop_privileges()
        # Load installed modules only after dropping privileges.
        sys.path.insert(0, "/usr/lib/credentialsd/uhid")
        from fido2 import cbor  # noqa: F401
        logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
        logging.getLogger("fido2").setLevel(logging.WARNING)
        if args.verbose:
            LOG.setLevel(logging.INFO)
        lock_fd = os.open(runtime + "/credentialsd-uhid-hybrid.lock",
                          os.O_CREAT | os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if args.ble_local:
            os.environ["CREDSD_ENABLE_HYBRID_BLE_TRANSPORT"] = "true"
        if args.gui or args.browser:
            os.environ.update(display)
            if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
                raise SystemExit("The Qt dialog needs a desktop display. Import DISPLAY or WAYLAND_DISPLAY into the user service environment.")
            try:
                from credentialsd_uhid_qt import run_dialog
            except ImportError:
                raise SystemExit("Install the Qt bridge module and PySide6 for --gui.") from None
            if args.browser:
                from credentialsd_uhid_browser import serve
                return serve(fd, open_phone, stopped)
            return run_dialog(lambda *values: run_session(fd, *values), args.hint, stopped)
        import qrcode  # noqa: F401
        run_session(fd, args.hint, show_qr, lambda message: print(message, file=sys.stderr),
                    stopped)
        print("Hybrid session ended; run again to connect a phone.", file=sys.stderr)
    finally:
        os.close(fd)
        if lock_fd is not None:
            os.close(lock_fd)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, RuntimeError, ValueError, EOFError):
        # Do not include exception repr: dependency errors could contain CTAP data.
        print("Hybrid bridge failed. Check installation, Bluetooth, phone and desktop session.",
              file=sys.stderr)
        raise SystemExit(1)

# SPDX-License-Identifier: LGPL-3.0-only
"""Present a persistent FIDO HID device and pair for phone-backed discovery."""
import logging
import os
import queue
import time

from fido2 import cbor
from credentialsd_uhid import HidEngine, Uhid

LOG = logging.getLogger("credentialsd-hybrid")


class BrowserBackend:
    def __init__(self, open_phone, notify, choose_hint):
        self.open_phone = open_phone
        self.notify = notify
        self.choose_hint = choose_hint
        self.discovery_cid = None
        self.phone = self.owner = None
        self.remaining = 0
        self.expires = 0

    def close(self):
        if self.phone:
            self.phone.close()
        self.phone = self.owner = self.discovery_cid = None
        self.remaining = 0

    def reset_channel(self, cid):
        if cid in (self.owner, self.discovery_cid):
            self.close()

    def call_channel(self, cid, data, cancel, keepalive):
        code = data[0]
        if code not in (1, 2, 4, 6, 8) or (code == 4 and data != b"\x04"):
            return b"\x01"
        if code in (1, 2):
            try:
                req = cbor.decode(data[1:])
                options = req.get(7 if code == 1 else 5, {})
                if not isinstance(options, dict):
                    return b"\x12"
            except (ValueError, TypeError, IndexError, AttributeError):
                return b"\x12"
            if code == 2 and options.get("up") is False:
                return b"\x2c"
        try:
            if self.phone and (time.monotonic() >= self.expires or not self.phone.present()):
                self.close()
            if code == 8:
                if data != b"\x08" or self.owner != cid or not self.remaining:
                    return b"\x30"
            elif code != 4 and self.owner is not None and self.owner != cid:
                return b"\x06"

            if not self.phone:
                if code not in (1, 2, 4):
                    return b"\x01"
                if cancel.is_set():
                    return b"\x2d"
                keepalive(1)
                hint = self.choose_hint(cancel) if code == 4 else ("create" if code == 1 else "get")
                if cancel.is_set():
                    return b"\x2d"
                self.phone = self.open_phone(hint)
                self.phone.connect(lambda uri: self.notify("qr", (hint, uri), cancel), cancel)
                self.expires = time.monotonic() + 30
                self.notify("connected", None, cancel)

            if code == 4:
                if self.owner is None:
                    self.discovery_cid = cid
                self.expires = time.monotonic() + 30
                return self.phone.info

            info = cbor.decode(self.phone.info[1:])
            if len(data) > info.get(5, 1024):
                return b"\x39"
            self.owner = cid
            self.discovery_cid = None
            if code != 8:
                self.remaining = 0
            response = self.phone.call(data, cancel, keepalive)
            LOG.info("Forwarded CTAP 0x%02x, returned status 0x%02x", code, response[0])
            if code == 2 and response[0] == 0:
                self.remaining = cbor.decode(response[1:]).get(5, 1) - 1
            elif code == 8:
                self.remaining -= 1
            if response[0] == 0 and (self.remaining > 0 or code not in (1, 2, 8)) and not cancel.is_set():
                self.expires = time.monotonic() + 30
            else:
                self.close()
            return response
        except (OSError, RuntimeError, ValueError, EOFError, AttributeError, TypeError, IndexError):
            self.close()
            LOG.info("Phone transaction ended before completion")
            return b"\x2d" if cancel.is_set() else b"\x7f"
        finally:
            if cancel.is_set():
                self.close()
            self.notify("done", None, cancel)


def serve(fd, open_phone, stopped):
    from PySide6.QtCore import QTimer
    from PySide6.QtGui import QPixmap
    from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QVBoxLayout
    from credentialsd_uhid_qt import qr_image

    app = QApplication([])
    app.setQuitOnLastWindowClosed(False)
    dialog = QDialog()
    dialog.setWindowTitle("Phone security key")
    layout = QVBoxLayout(dialog)
    status, image = QLabel(), QLabel()
    button = QPushButton("Cancel")
    create, sign_in = QPushButton("Create passkey"), QPushButton("Sign in")
    for widget in (status, image, create, sign_in, button):
        layout.addWidget(widget)
    button.clicked.connect(dialog.reject)
    events = queue.SimpleQueue()

    def choose_hint(cancel):
        choices = queue.SimpleQueue()
        events.put(("choose", choices, cancel))
        while not cancel.is_set():
            try:
                return choices.get(timeout=0.1)
            except queue.Empty:
                continue
        return None

    backend = BrowserBackend(open_phone, lambda *event: events.put(event), choose_hint)
    device = Uhid(fd=os.dup(fd), name="credentialsd Hybrid FIDO Bridge",
                  serial="credentialsd-hybrid", product=0xC0D2)
    engine = HidEngine(backend, device.send)
    current = None
    choices = None

    def select_hint(hint):
        nonlocal choices
        if choices is not None:
            choices.put(hint)
            choices = None
            create.hide()
            sign_in.hide()
            status.setText("Preparing the pairing code…")

    create.clicked.connect(lambda: select_hint("create"))
    sign_in.clicked.connect(lambda: select_hint("get"))

    def dismiss():
        nonlocal choices
        choices = None
        if current is not None:
            current.set()
        image.clear()

    dialog.rejected.connect(dismiss)

    def poll():
        nonlocal current, choices
        try:
            if stopped.is_set():
                if engine.active:
                    engine.active.cancel.set()
                else:
                    app.quit()
                    return
            else:
                report = device.receive(timeout=0)
                if report is not None:
                    engine.receive(report)
            engine.poll()
            if engine.failed:
                app.exit(1)
                return
            if not engine.active and backend.phone:
                if time.monotonic() >= backend.expires or not backend.phone.present():
                    backend.close()
            while not events.empty():
                kind, value, token = events.get_nowait()
                if kind == "done" and current is token:
                    dialog.hide()
                    image.clear()
                    current = choices = None
                elif kind == "choose" and not token.is_set():
                    current, choices = token, value
                    status.setText("What are you doing in the browser?")
                    create.show()
                    sign_in.show()
                    dialog.show()
                    dialog.raise_()
                elif kind == "qr" and not token.is_set():
                    current = token
                    create.hide()
                    sign_in.hide()
                    hint, uri = value
                    status.setText("Scan to create a passkey" if hint == "create" else "Scan to sign in")
                    image.setPixmap(QPixmap.fromImage(qr_image(uri, dialog.devicePixelRatioF())))
                    dialog.show()
                    dialog.raise_()
                elif kind == "connected" and current is token:
                    image.clear()
                    status.setText("Complete the request on your phone.")
        except (OSError, RuntimeError, ValueError):
            LOG.error("Browser listener failed")
            app.exit(1)

    timer = QTimer()
    timer.timeout.connect(poll)
    timer.start(10)
    LOG.info("Virtual USB security key ready for browser discovery")
    try:
        return app.exec()
    finally:
        timer.stop()
        device.close()
        if engine.active:
            engine.active.cancel.set()
        else:
            backend.close()

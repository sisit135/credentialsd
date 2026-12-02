# SPDX-License-Identifier: LGPL-3.0-only
"""Optional Qt pairing window for the hybrid launcher."""

import ctypes
import queue
import re
import threading

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QImage, QPixmap
from PySide6.QtWidgets import (
    QApplication, QComboBox, QDialog, QLabel, QPushButton, QVBoxLayout,
)


class QRcode(ctypes.Structure):
    _fields_ = [("version", ctypes.c_int), ("width", ctypes.c_int),
                ("data", ctypes.POINTER(ctypes.c_ubyte))]


def qr_image(uri, pixel_ratio=1.0):
    if not re.fullmatch(r"FIDO:/[0-9]+", uri):
        raise ValueError("invalid FIDO pairing URI")
    lib = ctypes.CDLL("libqrencode.so.4")
    lib.QRcode_encodeData.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                                      ctypes.c_int)
    lib.QRcode_encodeData.restype = ctypes.POINTER(QRcode)
    lib.QRcode_free.argtypes = (ctypes.POINTER(QRcode),)
    lib.QRcode_free.restype = None
    payload = uri.encode("ascii")
    code = lib.QRcode_encodeData(len(payload), payload, 0, 1)  # automatic version, EC level M
    if not code:
        raise RuntimeError("QR encoding failed")
    try:
        width = code.contents.width
        image = QImage(width + 8, width + 8, QImage.Format.Format_RGB32)
        image.fill(Qt.GlobalColor.white)
        for y in range(width):
            for x in range(width):
                if code.contents.data[y * width + x] & 1:
                    image.setPixel(x + 4, y + 4, 0xff000000)
    finally:
        lib.QRcode_free(code)
    scale = max(1, int(320 * pixel_ratio) // image.width())
    size = image.width() * scale
    image = image.scaled(size, size, mode=Qt.TransformationMode.FastTransformation)
    image.setDevicePixelRatio(pixel_ratio)
    return image


def run_dialog(session, hint, shutdown):
    app = QApplication([])
    dialog = QDialog()
    dialog.setWindowTitle("Pair your phone")
    layout = QVBoxLayout(dialog)
    status = QLabel("Choose what you want to do.")
    status.setWordWrap(True)
    layout.addWidget(status)
    operation = QComboBox()
    operation.addItem("Sign in", "get")
    operation.addItem("Create passkey", "create")
    operation.setCurrentIndex(operation.findData(hint))
    layout.addWidget(operation)
    image = QLabel()
    image.setAlignment(Qt.AlignmentFlag.AlignCenter)
    image.hide()
    layout.addWidget(image)
    start = QPushButton("Show QR code")
    layout.addWidget(start)
    close = QPushButton("Close")
    layout.addWidget(close)

    events = queue.SimpleQueue()
    cancel = threading.Event()
    worker = None
    issue = None

    def work(selected_hint):
        try:
            session(selected_hint, lambda uri: events.put(("qr", uri)),
                    lambda message: events.put(("status", message)), cancel)
        except (OSError, RuntimeError, ValueError, EOFError):
            events.put(("error", "Pairing ended with an error. Check Bluetooth and try again."))
        finally:
            events.put(("done", None))

    def begin():
        nonlocal worker, issue
        issue = None
        cancel.clear()
        operation.setEnabled(False)
        start.setEnabled(False)
        close.setText("Cancel")
        status.setText("Starting pairing…")
        worker = threading.Thread(target=work, args=(operation.currentData(),))
        worker.start()

    def stop_or_close():
        nonlocal issue
        if worker is None:
            dialog.reject()
            return
        issue = "Pairing cancelled."
        cancel.set()
        image.clear()
        image.hide()
        status.setText("Ending session…")
        close.setEnabled(False)

    def poll():
        nonlocal worker, issue
        if shutdown.is_set():
            dialog.reject()
            return
        while not events.empty():
            kind, value = events.get_nowait()
            if kind == "qr" and not cancel.is_set():
                try:
                    image.setPixmap(QPixmap.fromImage(qr_image(value, image.devicePixelRatioF())))
                except (OSError, RuntimeError, ValueError):
                    issue = "Could not render the QR code. Check that libqrencode is installed."
                    cancel.set()
                    status.setText(issue)
                else:
                    image.show()
                    status.setText("Scan with your phone. Keep Bluetooth enabled.")
            elif kind == "status" and issue is None:
                image.clear()
                image.hide()
                status.setText(value)
            elif kind == "error" and issue is None:
                issue = value
            elif kind == "done":
                worker.join()
                worker = None
                image.clear()
                image.hide()
                status.setText(issue or "Phone session ended.")
                operation.setEnabled(True)
                start.setText("Try again")
                start.setEnabled(True)
                close.setText("Close")
                close.setEnabled(True)

    start.clicked.connect(begin)
    close.clicked.connect(stop_or_close)
    timer = QTimer(dialog)
    timer.timeout.connect(poll)
    timer.start(50)
    try:
        dialog.exec()
    finally:
        timer.stop()
        cancel.set()
        if worker is not None:
            worker.join()
    return 0

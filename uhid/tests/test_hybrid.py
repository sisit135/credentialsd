# SPDX-License-Identifier: LGPL-3.0-only
"""Real socketpair tests for the hybrid frontend, without a physical phone."""
import queue
import socket
import struct
import threading
import time
import unittest

from fido2 import cbor
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice
from fido2.hid.base import HidDescriptor

import credentialsd_uhid as u
from credentialsd_uhid_hybrid import HybridBackend
from test_uhid import Backend, initial, unpack


class HybridTest(unittest.TestCase):
    def setUp(self):
        left, right = socket.socketpair()
        self.backend = HybridBackend(left)
        self.peer = HybridBackend(right)
        self.info = b"\0" + cbor.encode({
            1: ["FIDO_2_1"], 3: b"a" * 16, 4: {"rk": True, "uv": True},
            5: 16384, 9: ["hybrid"], 0x81: b"phone metadata",
        })
        self.backend.info = u.adapt_get_info(self.info)

    def tearDown(self):
        self.backend.close()
        self.peer.close()

    def test_handshake_uses_real_capabilities(self):
        qr = "FIDO:/123456789"
        self.peer.send(b"Q", qr.encode())
        self.peer.send(b"I", self.info)
        shown = []
        self.backend.connect(shown.append, threading.Event(), budget=1)
        self.assertEqual(shown, [qr])
        info = cbor.decode(self.backend.info[1:])
        self.assertEqual(info[9], ["usb"])
        self.assertEqual(info[5], u.MAX_MESSAGE)
        self.assertEqual(info[4], {"rk": True, "uv": True})
        self.assertEqual(info[0x81], b"phone metadata")

    def test_no_fake_key_before_successful_connection(self):
        self.backend.info = None
        self.peer.send(b"I", self.info)
        with self.assertRaises(ValueError):
            self.backend.connect(lambda _: None, threading.Event(), budget=1)
        self.assertIsNone(self.backend.info)

    def test_cached_getinfo_does_not_reset_assertion_state(self):
        self.assertEqual(self.backend.call(b"\x04", threading.Event(), lambda _: None),
                         self.backend.info)
        self.assertIsNone(self.peer.receive(0))

    def test_framing_handles_partial_and_concatenated_frames(self):
        self.peer.sock.sendall(b"\0\0")
        self.assertIsNone(self.backend.receive(0))
        self.peer.sock.sendall(b"\0\x03R\0\xaa\0\0\0\x02R\x2e")
        self.assertEqual(self.backend.receive(), (b"R", b"\0\xaa"))
        self.assertEqual(self.backend.receive(), (b"R", b"\x2e"))

    def test_oversized_untrusted_frames_fail_before_allocation(self):
        self.peer.sock.sendall(struct.pack(">I", 0xffffffff))
        with self.assertRaises(ValueError):
            self.backend.receive()

    def test_browser_hash_and_signed_bytes_cross_socket_unchanged(self):
        # Exercise Yubico's HID and CTAP implementations through the real engine
        # and private socket. The peer replaces ONLY the physical phone here.
        digest = bytes(range(32))
        auth = b"a" * 32 + b"\x01\0\0\0\x01"
        signature = b"opaque-phone-signature"
        response = b"\0" + cbor.encode({
            1: {"id": b"credential", "type": "public-key"},
            2: auth, 3: signature,
        })
        received = queue.Queue()

        def phone():
            received.put(self.peer.receive(2))
            self.peer.send(b"R", response)

        worker = threading.Thread(target=phone)
        worker.start()
        packets = queue.Queue()
        engine = u.HidEngine(self.backend, packets.put, pin_channel=True)

        class Connection:
            def write_packet(self, report):
                engine.receive(report)

            def read_packet(self):
                until = time.monotonic() + 3
                while time.monotonic() < until:
                    engine.poll()
                    try:
                        return packets.get(timeout=0.01)
                    except queue.Empty:
                        pass
                raise TimeoutError("HID response missing")

        descriptor = HidDescriptor("test", u.VID, 0xc0d2, 64, 64,
                                   "Hybrid bridge", "credentialsd-hybrid")
        client = Ctap2(CtapHidDevice(descriptor, Connection()))
        assertion = client.get_assertion("example.com", digest,
            [{"id": b"credential", "type": "public-key"}])
        worker.join(2)
        tag, request = received.get_nowait()
        self.assertEqual(tag, b"C")
        self.assertEqual(request[0], 2)
        self.assertEqual(cbor.decode(request[1:])[2], digest)
        self.assertEqual(bytes(assertion.auth_data), auth)
        self.assertEqual(assertion.signature, signature)

    def test_silent_preflight_is_rejected_without_prompting_phone(self):
        data = b"\x02" + cbor.encode({1: "example.com", 2: b"h" * 32, 5: {"up": False}})
        self.assertEqual(self.backend.call(data, threading.Event(), lambda _: None), b"\x2c")
        self.assertIsNone(self.peer.receive(0))

    def test_non_getinfo_status_and_payload_are_opaque(self):
        payload = b"\xde\x01\x02\x03"
        self.peer.send(b"R", payload)
        self.assertEqual(self.backend.call(b"\x08", threading.Event(), lambda _: None), payload)
        self.assertEqual(self.peer.receive(), (b"C", b"\x08"))

    def test_cancel_closes_session_even_when_response_races(self):
        cancel = threading.Event()
        result = queue.Queue()
        worker = threading.Thread(target=lambda: result.put(
            self.backend.call(b"\x01\xa0", cancel, lambda _: None)))
        worker.start()
        self.assertEqual(self.peer.receive(2), (b"C", b"\x01\xa0"))
        cancel.set()
        self.assertEqual(self.peer.receive(2), (b"X", b""))
        self.peer.send(b"R", b"\0\xa0")
        worker.join(2)
        self.assertEqual(result.get_nowait(), b"\x2d")
        self.assertFalse(self.backend.present())
        with self.assertRaises(EOFError):
            self.backend.call(b"\x08", threading.Event(), lambda _: None)

    def test_disconnect_removes_presence(self):
        self.peer.close()
        self.assertFalse(self.backend.present())
        with self.assertRaises(EOFError):
            self.backend.receive()

    def test_session_cannot_be_taken_by_another_hid_channel(self):
        backend, packets = Backend(), []
        engine = u.HidEngine(backend, packets.append, pin_channel=True)
        channels = []
        for _ in range(2):
            engine.receive(initial(u.BROADCAST, u.INIT, 8, b"nonce123"))
            channels.append(struct.unpack_from(">I", unpack(packets)[2], 8)[0])
            packets.clear()
        for report in u.frame(channels[0], u.CBOR, b"\x06\xa0"):
            engine.receive(report)
        deadline = time.monotonic() + 2
        while engine.active and time.monotonic() < deadline:
            engine.poll()
            time.sleep(0.001)
        packets.clear()
        for report in u.frame(channels[1], u.CBOR, b"\x08"):
            engine.receive(report)
        self.assertEqual(unpack(packets)[1:], (u.ERROR, bytes([u.CHANNEL_BUSY])))
        self.assertEqual(backend.calls, [b"\x06\xa0"])

    def test_hybrid_identity_has_distinct_product_and_serial(self):
        event = u.create_event("Hybrid", "credentialsd-hybrid", 0xc0d2)
        self.assertEqual(event[196:260].rstrip(b"\0"), b"credentialsd-hybrid")
        self.assertEqual(struct.unpack_from("=I", event, 268)[0], 0xc0d2)

    def test_cancel_after_worker_queued_reply_still_retires_session(self):
        from unittest.mock import patch
        backend, packets = Backend(), []
        engine = u.HidEngine(backend, packets.append, pin_channel=True)
        engine.receive(initial(u.BROADCAST, u.INIT, 8, b"nonce123"))
        cid = struct.unpack_from(">I", unpack(packets)[2], 8)[0]
        packets.clear()
        # Run the worker synchronously, leaving its completed result queued.
        with patch.object(threading.Thread, "start", lambda _: engine.run_operation(engine.active)):
            engine.receive(u.frame(cid, u.CBOR, b"\x08")[0])
        engine.receive(u.frame(cid, u.CANCEL, b"")[0])
        engine.poll()
        self.assertEqual(unpack(packets)[1:], (u.CBOR, b"\x2d"))
        self.assertTrue(engine.failed)


if __name__ == "__main__":
    unittest.main()

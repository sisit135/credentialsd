# SPDX-License-Identifier: LGPL-3.0-only
"""Protocol/security regression tests. No real credentials or device required."""
import queue
import socket
import struct
import threading
import time
import unittest
from unittest.mock import patch

import credentialsd_uhid as u


def unpack(reports):
    cid, tag, length = struct.unpack_from(">IBH", reports[0])
    data = reports[0][7:]
    for seq, report in enumerate(reports[1:]):
        assert struct.unpack_from(">IB", report) == (cid, seq)
        data += report[5:]
    return cid, tag & 127, data[:length]


def initial(cid, command, length, payload=b""):
    return (struct.pack(">IBH", cid, command | 128, length) + payload).ljust(64, b"\0")


class Backend:
    def __init__(self):
        self.calls = []
        self.response = b"\0\xa0"
        self.started = threading.Event()
        self.release = threading.Event()
        self.release.set()
        self.cancel = None

    def call(self, data, cancel, keepalive):
        self.calls.append(data)
        self.cancel = cancel
        keepalive(2)
        self.started.set()
        self.release.wait(2)
        return self.response


class EngineTest(unittest.TestCase):
    def setUp(self):
        self.backend = Backend()
        self.sent = []
        self.now = 10.0
        self.engine = u.HidEngine(self.backend, self.sent.append, clock=lambda: self.now)
        self.cid = self.new_channel()

    def new_channel(self):
        self.engine.receive(initial(u.BROADCAST, u.INIT, 8, b"12345678"))
        cid, command, data = unpack(self.sent)
        self.assertEqual((cid, command, data[:8]), (u.BROADCAST, u.INIT, b"12345678"))
        self.assertEqual(len(data), 17)
        self.assertEqual(data[-1], 0x0C)
        self.sent.clear()
        return struct.unpack_from(">I", data, 8)[0]

    def send(self, command, data=b"", cid=None):
        for report in u.frame(self.cid if cid is None else cid, command, data):
            self.engine.receive(report)

    def finish(self):
        deadline = time.monotonic() + 2
        while self.engine.active and time.monotonic() < deadline:
            self.engine.poll()
            time.sleep(0.001)
        self.assertIsNone(self.engine.active)

    def tearDown(self):
        self.backend.release.set()
        self.finish()

    def test_ping_fragment_boundaries(self):
        for length in (0, 1, 57, 58, 116, 117, 1024, u.MAX_MESSAGE):
            with self.subTest(length=length):
                data = bytes(i % 251 for i in range(length))
                self.send(u.PING, data)
                self.assertEqual(unpack(self.sent), (self.cid, u.PING, data))
                self.sent.clear()

    def test_maximum_length_and_sequence(self):
        reports = u.frame(self.cid, u.PING, b"a" * u.MAX_MESSAGE)
        self.assertEqual(len(reports), 129)
        self.assertEqual(reports[-1][4], 127)
        with self.assertRaises(ValueError):
            u.frame(self.cid, u.PING, b"a" * (u.MAX_MESSAGE + 1))

    def test_oversize_incoming_is_rejected(self):
        self.engine.receive(initial(self.cid, u.CBOR, u.MAX_MESSAGE + 1))
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x03"))
        self.assertFalse(self.engine.partial)

    def test_invalid_sequence_drops_partial(self):
        reports = u.frame(self.cid, u.PING, b"x" * 100)
        self.engine.receive(reports[0])
        self.engine.receive(reports[1][:4] + b"\x01" + reports[1][5:])
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x04"))
        self.assertFalse(self.engine.partial)

    def test_partial_timeout(self):
        self.engine.receive(u.frame(self.cid, u.PING, b"x" * 100)[0])
        self.now += 3
        self.engine.poll()
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x05"))
        self.assertFalse(self.engine.partial)

    def test_unallocated_channel(self):
        self.send(u.PING, b"x", cid=0x123)
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x0b"))

    def test_zero_channel_init(self):
        self.send(u.INIT, b"12345678", cid=0)
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x0b"))

    def test_broadcast_only_accepts_init(self):
        self.send(u.PING, b"x", cid=u.BROADCAST)
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x0b"))

    def test_cid_collision_and_reserved_ids(self):
        # Collision is retried; 0 and ffffffff are outside randbelow's range.
        with patch.object(u.secrets, "randbelow", side_effect=[self.cid - 1, 42]):
            self.assertEqual(self.new_channel(), 43)

    def test_channel_allocation_bounded(self):
        for _ in range(31):
            self.new_channel()
        self.send(u.INIT, b"12345678", cid=u.BROADCAST)
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x06"))
        self.assertEqual(len(self.engine.channels), 32)

    def test_idle_cids_expire(self):
        self.now += 300
        self.engine.poll()
        self.assertFalse(self.engine.channels)

    def test_channel_pressure_reclaims_idle_channel(self):
        for _ in range(31):
            self.new_channel()
        self.now += 3
        self.new_channel()
        self.assertEqual(len(self.engine.channels), 32)
        self.assertNotIn(self.cid, self.engine.channels)

    def test_optional_zero_report_id(self):
        report = u.frame(self.cid, u.PING, b"abc")[0]
        self.engine.receive(b"\0" + report)
        self.assertEqual(unpack(self.sent)[2], b"abc")

    def test_malformed_report_lengths_ignored(self):
        for size in (0, 1, 5, 63, 66, 512):
            self.engine.receive(b"x" * size)
        self.assertFalse(self.sent)

    def test_unadvertised_commands_rejected(self):
        for command in (3, 4, 8, 59, 63, 64):
            self.send(command)
            self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x01"))
            self.sent.clear()

    def test_empty_cbor_rejected(self):
        self.send(u.CBOR)
        self.assertEqual(unpack(self.sent)[1:], (u.ERROR, b"\x03"))
        self.assertFalse(self.backend.calls)

    def test_cbor_preserves_payload_and_status(self):
        for payload in (b"\x01\xa0", b"\x02\xa0", b"\x06\xa0", b"\x08", b"\x40\xa0"):
            self.backend.response = b"\x31"
            self.send(u.CBOR, payload)
            self.finish()
            self.assertEqual(self.backend.calls[-1], payload)
            self.assertEqual(unpack(self.sent[-1:])[1:], (u.CBOR, b"\x31"))
            self.sent.clear()

    def test_busy_while_fragmenting(self):
        other = self.new_channel()
        self.engine.receive(u.frame(self.cid, u.PING, b"x" * 100)[0])
        self.send(u.PING, b"x", cid=other)
        self.assertEqual(unpack(self.sent), (other, u.ERROR, b"\x06"))

    def test_cancel_has_no_reply_and_is_not_sent_by_another_cid(self):
        other = self.new_channel()
        self.backend.release.clear()
        self.send(u.CBOR, b"\x01\xa0")
        self.assertTrue(self.backend.started.wait(1))
        self.send(u.CANCEL, cid=other)
        self.assertFalse(self.backend.cancel.is_set())
        self.assertFalse(self.sent)
        self.send(u.CANCEL)
        self.assertTrue(self.backend.cancel.is_set())
        self.assertFalse(self.sent)
        self.backend.release.set()
        self.finish()
        self.assertEqual(unpack(self.sent[-1:])[1:], (u.CBOR, b"\x2d"))

    def test_no_concurrent_card_calls(self):
        other = self.new_channel()
        self.backend.release.clear()
        self.send(u.CBOR, b"\x04")
        self.assertTrue(self.backend.started.wait(1))
        self.send(u.CBOR, b"\x04", cid=other)
        self.assertEqual(unpack(self.sent), (other, u.ERROR, b"\x06"))
        self.assertEqual(len(self.backend.calls), 1)
        self.sent.clear()

    def test_keepalive_repeats_even_when_card_reports_only_status_changes(self):
        self.backend.release.clear()
        self.send(u.CBOR, b"\x01\xa0")
        self.assertTrue(self.backend.started.wait(1))
        for _ in range(3):
            self.now += 0.11
            self.engine.poll()
        self.assertEqual(len(self.sent), 3)
        for report in self.sent:
            self.assertEqual(unpack([report])[1:], (u.KEEPALIVE, b"\x02"))
        self.sent.clear()

    def test_init_resync_suppresses_stale_response(self):
        self.backend.release.clear()
        self.send(u.CBOR, b"\x01\xa0")
        self.assertTrue(self.backend.started.wait(1))
        self.send(u.INIT, b"87654321")
        self.assertEqual(unpack(self.sent)[1], u.INIT)
        self.assertTrue(self.backend.cancel.is_set())
        self.sent.clear()
        self.backend.release.set()
        self.finish()
        self.assertFalse(self.sent)

    def test_backend_failure_disconnects(self):
        with patch.object(self.backend, "call", side_effect=OSError("card removed")):
            self.send(u.CBOR, b"\x04")
            self.finish()
        self.assertTrue(self.engine.failed)
        self.assertEqual(unpack(self.sent[-1:])[1:], (u.CBOR, b"\x7f"))

    def test_timeout_requests_cancel_before_hard_failure(self):
        self.backend.release.clear()
        self.send(u.CBOR, b"\x04")
        self.assertTrue(self.backend.started.wait(1))
        self.now += 120
        self.engine.poll()
        self.assertTrue(self.backend.cancel.is_set())
        self.now += 5
        with self.assertRaises(TimeoutError):
            self.engine.poll()
        self.now -= 5
        self.sent.clear()


class InteropTest(unittest.TestCase):
    """Use Yubico's independent parser/client instead of our own frame decoder."""

    def test_hid_client_ping_fragmentation_and_get_info(self):
        from fido2 import cbor
        from fido2.ctap2 import Ctap2
        from fido2.hid import CtapHidDevice
        from fido2.hid.base import HidDescriptor, parse_report_descriptor

        self.assertEqual(parse_report_descriptor(u.REPORT_DESCRIPTOR), (64, 64))
        info = {1: ["FIDO_2_1", "U2F_V2"], 3: b"a" * 16,
                4: {"rk": True, "clientPin": True}, 5: 65535,
                6: [1, 2], 9: ["nfc"], 0x80: b"vendor-data"}
        backend = Backend()
        backend.response = u.adapt_get_info(b"\0" + cbor.encode(info))

        class Connection:
            def __init__(self):
                self.sent = queue.Queue()
                self.engine = u.HidEngine(backend, self.sent.put)

            def write_packet(self, report):
                self.engine.receive(report)

            def read_packet(self):
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    self.engine.poll()
                    try:
                        return self.sent.get(timeout=0.01)
                    except queue.Empty:
                        pass
                raise TimeoutError("in-memory CTAP client stalled")

            def close(self):
                pass

        descriptor = HidDescriptor("memory", u.VID, u.PID, 64, 64, u.NAME, u.SERIAL)
        client = CtapHidDevice(descriptor, Connection())
        self.assertEqual(client.capabilities, 0x0C)
        for length in (0, 58, 117, 2048, u.MAX_MESSAGE):
            data = bytes(i % 256 for i in range(length))
            self.assertEqual(client.ping(data), data)
        ctap = Ctap2(client)
        self.assertEqual(ctap.info.transports, ["usb"])
        self.assertEqual(ctap.info.versions, ["FIDO_2_1"])
        self.assertEqual(ctap.info.max_msg_size, u.MAX_MESSAGE)
        self.assertTrue(ctap.info.options["clientPin"])
        adapted = cbor.decode(backend.response[1:])
        self.assertEqual(adapted[0x80], b"vendor-data")
        self.assertEqual(adapted[3], b"a" * 16)

    def test_get_info_error_status_untouched(self):
        self.assertEqual(u.adapt_get_info(b"\x01"), b"\x01")

    def test_registration_and_real_signature_roundtrip_with_synthetic_card(self):
        # This validates CTAP interoperability/signature integrity, NOT hardware
        # PIN/UV. The temporary test key is never used by the production bridge.
        import hashlib
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from fido2 import cbor
        from fido2.cose import ES256
        from fido2.ctap2 import Ctap2
        from fido2.hid import CtapHidDevice
        from fido2.hid.base import HidDescriptor
        from fido2.server import Fido2Server
        from fido2.webauthn import (
            AttestedCredentialData, AttestationObject, AuthenticatorData,
            CollectedClientData, RegistrationResponse,
            AuthenticatorAttestationResponse, AuthenticationResponse,
            AuthenticatorAssertionResponse,
        )
        private = ec.generate_private_key(ec.SECP256R1())
        credential_id = b"temporary-test-credential"
        credential = AttestedCredentialData.create(
            b"\0" * 16, credential_id, ES256.from_cryptography_key(private.public_key()))
        rp_hash = hashlib.sha256(b"example.com").digest()

        class SyntheticCard:
            def call(self, command, data, cancel, keepalive):
                if data == b"\x04":
                    response = {1: ["FIDO_2_0"], 3: b"\0" * 16, 5: 1024, 9: ["nfc"]}
                elif data[0] == 1:
                    request = cbor.decode(data[1:])
                    assert request[2]["id"] == "example.com"
                    auth = AuthenticatorData.create(
                        rp_hash, AuthenticatorData.FLAG.UP | AuthenticatorData.FLAG.AT,
                        0, credential)
                    response = {1: "none", 2: auth, 3: {}}
                elif data[0] == 2:
                    request = cbor.decode(data[1:])
                    assert request[1] == "example.com"
                    auth = AuthenticatorData.create(rp_hash, AuthenticatorData.FLAG.UP, 1)
                    signature = private.sign(auth + request[2], ec.ECDSA(hashes.SHA256()))
                    response = {1: {"id": credential_id, "type": "public-key"},
                                2: auth, 3: signature}
                else:
                    return b"\x01"
                return b"\0" + cbor.encode(response)

        class Connection:
            def __init__(self):
                self.sent = queue.Queue()
                self.engine = u.HidEngine(u.PcscBackend(SyntheticCard()), self.sent.put)

            def write_packet(self, data):
                self.engine.receive(data)

            def read_packet(self):
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    self.engine.poll()
                    try:
                        return self.sent.get(timeout=0.01)
                    except queue.Empty:
                        pass
                raise TimeoutError("synthetic card timed out")

        descriptor = HidDescriptor("memory", u.VID, u.PID, 64, 64, u.NAME, u.SERIAL)
        client = Ctap2(CtapHidDevice(descriptor, Connection()))
        server = Fido2Server({"id": "example.com", "name": "Test RP"})
        creation, state = server.register_begin({"id": b"tester", "name": "Test"})
        client_data = CollectedClientData.create(
            "webauthn.create", creation.public_key.challenge, "https://example.com")
        made = client.make_credential(
            client_data.hash, {"id": "example.com", "name": "Test RP"},
            {"id": b"tester", "name": "Test"}, [{"type": "public-key", "alg": -7}])
        registered = server.register_complete(state, RegistrationResponse(
            raw_id=credential_id, response=AuthenticatorAttestationResponse(
                client_data=client_data, attestation_object=AttestationObject.create(
                    made.fmt, made.auth_data, made.att_stmt))))
        options, state = server.authenticate_begin([registered.credential_data])
        client_data = CollectedClientData.create(
            "webauthn.get", options.public_key.challenge, "https://example.com")
        assertion = client.get_assertion("example.com", client_data.hash,
                                        [{"id": credential_id, "type": "public-key"}])
        response = AuthenticationResponse(raw_id=credential_id,
            response=AuthenticatorAssertionResponse(client_data=client_data,
                authenticator_data=assertion.auth_data, signature=assertion.signature))
        verified = server.authenticate_complete(state, [registered.credential_data], response)
        self.assertEqual(verified.credential_id, credential_id)
        # Signature verification must fail if the original client hash changes.
        changed = CollectedClientData.create(
            "webauthn.get", options.public_key.challenge, "https://example.com", extra=True)
        modified = AuthenticationResponse(raw_id=credential_id,
            response=AuthenticatorAssertionResponse(client_data=changed,
                authenticator_data=assertion.auth_data, signature=assertion.signature))
        with self.assertRaisesRegex(ValueError, "Invalid signature"):
            server.authenticate_complete(state, [registered.credential_data], modified)

    def test_uhid_create_abi_layout(self):
        event = u.create_event()
        self.assertEqual(len(event), 4 + 276 + len(u.REPORT_DESCRIPTOR))
        self.assertEqual(struct.unpack_from("=I", event)[0], u.CREATE2)
        self.assertEqual(event[196:260].rstrip(b"\0"), u.SERIAL.encode())
        self.assertEqual(struct.unpack_from("=HHII", event, 260),
                         (len(u.REPORT_DESCRIPTOR), 3, u.VID, u.PID))

    def test_kernel_output_event_without_and_with_report_id(self):
        for prefix in (b"", b"\0"):
            with self.subTest(prefix=prefix):
                kernel, daemon = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
                try:
                    device = u.Uhid.__new__(u.Uhid)
                    device.fd = daemon.fileno()
                    report = prefix + initial(123, u.PING, 3, b"abc")
                    event = (struct.pack("=I", u.OUTPUT) + report.ljust(4096, b"\0")
                             + struct.pack("=HB", len(report), 1))
                    kernel.send(event)
                    self.assertEqual(device.receive(), report)
                finally:
                    daemon.close()
                    kernel.close()

    def test_kernel_feature_report_gets_explicit_error(self):
        kernel, daemon = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        try:
            device = u.Uhid.__new__(u.Uhid)
            device.fd = daemon.fileno()
            kernel.send(struct.pack("=IIBB", u.GET_REPORT, 123, 0, 0))
            self.assertIsNone(device.receive())
            self.assertEqual(struct.unpack("=IIHH", kernel.recv(100)),
                             (u.GET_REPORT_REPLY, 123, u.errno.EOPNOTSUPP, 0))
        finally:
            daemon.close()
            kernel.close()


if __name__ == "__main__":
    unittest.main()

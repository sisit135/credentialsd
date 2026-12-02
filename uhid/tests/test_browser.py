import threading
import unittest
from unittest.mock import Mock

from fido2 import cbor
from credentialsd_uhid_browser import BrowserBackend


PHONE_INFO = b"\0" + cbor.encode({
    1: ["FIDO_2_1"], 3: bytes(range(16)), 4: {"rk": False}, 5: 2048, 9: ["usb"],
})


class BrowserLifecycle(unittest.TestCase):
    def setUp(self):
        self.open = Mock()
        self.notify = Mock()
        self.choose = Mock(return_value="create")
        self.backend = BrowserBackend(self.open, self.notify, self.choose)
        self.phone = self.open.return_value
        self.phone.info = PHONE_INFO
        self.phone.call.return_value = b"\0" + cbor.encode({})
        self.cancel = threading.Event()

    def call(self, code, body=None, cid=10):
        data = bytes([code]) + (cbor.encode(body) if body is not None else b"")
        return self.backend.call_channel(cid, data, self.cancel, Mock())

    def test_discovery_uses_phone_info_and_reuses_session_for_create(self):
        self.assertEqual(self.call(2, {5: {"up": False}}), b"\x2c")
        self.open.assert_not_called()
        self.notify.assert_not_called()
        self.assertEqual(self.call(4), PHONE_INFO)
        self.assertEqual(self.call(4), PHONE_INFO)
        self.choose.assert_called_once_with(self.cancel)
        self.open.assert_called_once_with("create")
        self.phone.call.assert_not_called()
        self.assertEqual(self.call(1, {}, cid=11), self.phone.call.return_value)
        self.phone.call.assert_called_once()
        self.phone.close.assert_called_once()

    def test_discovery_after_disconnect_pairs_for_fresh_info(self):
        self.assertEqual(self.call(4), PHONE_INFO)
        next_phone = Mock(info=b"\0" + cbor.encode({1: ["FIDO_2_0"], 5: 1024, 9: ["usb"]}))
        self.phone.present.return_value = False
        self.open.return_value = next_phone
        self.assertEqual(self.call(4), next_phone.info)
        self.phone.close.assert_called_once()

    def test_cancel_discovery_before_scanning(self):
        def cancel_choice(cancel):
            cancel.set()
        self.choose.side_effect = cancel_choice
        self.assertEqual(self.call(4), b"\x2d")
        self.open.assert_not_called()

    def test_cancel_during_pairing(self):
        def cancel_pairing(show, stop):
            show("FIDO:/001")
            stop.set()
            raise TimeoutError()
        self.phone.connect.side_effect = cancel_pairing
        self.assertEqual(self.call(2, {}), b"\x2d")
        self.phone.call.assert_not_called()
        self.phone.close.assert_called_once()
        self.assertIsNone(self.backend.phone)

    def test_discovery_propagates_handshake_failure(self):
        self.phone.connect.side_effect = EOFError()
        self.assertEqual(self.call(4), b"\x7f")
        self.phone.call.assert_not_called()
        self.phone.close.assert_called_once()

    def test_assertion_continuation(self):
        self.phone.call.return_value = b"\0" + cbor.encode({5: 2})
        self.call(2, {})
        self.assertEqual(self.call(8, cid=11), b"\x30")
        self.assertEqual(self.call(8), self.phone.call.return_value)
        self.assertIsNone(self.backend.phone)
        self.open.assert_called_once()

    def test_resync_discards_continuation(self):
        self.phone.call.return_value = b"\0" + cbor.encode({5: 2})
        self.call(2, {})
        self.backend.reset_channel(10)
        self.assertEqual(self.call(8), b"\x30")

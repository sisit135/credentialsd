# Qt pairing dialog for the USB FIDO hybrid bridge

The desktop service presents a USB FIDO HID device. A browser capability
query opens the Qt pairing dialog. The phone supplies the discovery response
and handles enrollment and verification. [Architecture and data flow](usb-fido-hybrid-data-flow.md)

## Hardware results

| Requestor | Phone and provider | Outcome |
|---|---|---|
| Arch Linux x86_64, Brave Browser 157.1.99.55 | Android 17, GMS FIDO provider, OPA Key app backend | Enrollment to persistent Android KeyStore working, user-reported on 2 December 2026 |

This result applies to the tested build. Repeat enrollment after the
discovery change and verify a signed assertion after restarting the bridge
and phone. Transport route and cancellation behavior remain unverified on
this setup.

## MVP implementation

The launcher now supports `--gui` through PySide6. The Qt event loop consumes
status and QR events from a Python worker queue, keeping the existing Unix
socket between the launcher and Rust child. The renderer passes the complete
URI as bytes to `QRcode_encodeData`. Route reporting and finer transport error
messages remain pending.

An offscreen Qt test decoded the rendered URI with ZXing at 1×, 1.5× and 2×.
With a simulated session it checked that cancel hides the QR, retry displays
a fresh payload, connection clears the image, and window close stops the
worker. All 43 existing UHID tests also passed.

## Implementation sequence

1. **Implemented.** Run a desktop user service and respond to CTAPHID INIT
   locally. On a cold getInfo, ask for the ceremony type in Qt and generate
   the corresponding QR. Keep the pending request alive during pairing.
2. **Implemented.** Read getInfo over the authenticated phone channel and
   return it through the USB transport adapter. Reuse that connection for the
   ceremony. Discard it on cancellation, disconnect or expiry. Keep the
   virtual HID device available for later requests.
3. **Next.** Measure Brave and Firefox getInfo deadlines against human scan
   times. Check whether background discovery or device-list tools trigger Qt.
   Verify create, cancellation and re-discovery on the Android 17 setup.
4. **Next.** Verify persistent credentials with a signed assertion after a
   restart. Test discoverable sign-in and username-based sign-in separately
   because the latter can depend on silent probes.
5. **Pending.** Move the long-running UHID listener and latency-sensitive
   pairing flow from the Python prototype to Rust. Keep device and network
   waits off the UI event loop. [Development guidelines](../CONTRIBUTING.md#coding-style)
6. **Pending.** Report the negotiated transport route and distinguish pairing
   timeout, radio-off and connection failure where the backend exposes them.
   Verify strict FFF9 matching and optional BLE CoC with WebSocket fallback.

## Specification checks run on the checkpoint

Expected values below are derived from the Proposed Standard algorithms. The QR test compiled the actual digit encoder from the Cargo.lock revision efa374d. The HID test called the checkpoint's Python frame function. [CTAP 2.3 QR-initiated transactions](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#hybrid-qr-initiated) · [USB packet structure](https://fidoalliance.org/specs/fido-v2.3-ps-20260226/fido-client-to-authenticator-protocol-v2.3-ps-20260226.html#usb-message-and-packet-structure)

| Exercised behavior | Expected result | Observed |
|---|---|---|
| Decimal encoding, empty and partial groups | Empty input produces empty text. One through six bytes produce widths 3, 5, 8, 10, 13, 15. Input hex 01 02 produces 00513 (little endian). | All seven lengths matched |
| Full group and following group | Seven FF bytes produce 72057594037927935. Seven zero bytes followed by 02 produce 17 zero digits followed by 002. | Both matched |
| 58-byte CTAPHID_CBOR, CID 01020304, payload bytes 00 through 39 hex | First 64-byte report starts 0102030490003a and carries 57 payload bytes. Second starts 010203040039 and ends in 58 zero padding bytes (implementation padding). | Both reports matched byte for byte |
| Maximum 64-byte-report message | 7,609 bytes fit in one initial and 128 continuation reports. Last sequence is 127. Encoder rejects 7,610 bytes. | Both boundaries matched |

## Integration acceptance

- Decode a screenshot from the implemented Qt dialog with an independent QR decoder at normal and high DPI. Expect the exact backend URI, including prefix and decimal leading zeros. Decode CBOR and check key 0 is a 33-byte compressed P-256 key, key 1 a 16-byte secret and key 5 the selected operation hint. Repeat after retry and confirm the secret changes.
- On a BlueZ host, exercise a matching FFF9 advert, a wrong-session advert and a supported extended advert with PSM. Expect only the matching phone to progress. Verify direct BLE with a peer offering CoC, then force a failed CoC connection and verify WebSocket fallback with relay connectivity. Record the selected route from transport instrumentation without logging pairing material.
- Complete create and get in Firefox and Chromium. Verify registration and assertion at the relying party, including the challenge, origin and assertion signature. Cancel during scanning and during a pending assertion. Verify the HID device remains available, then check for fresh pairing and absence of late replies in the next session.

The software checks cover QR digit encoding and outgoing HID framing. The revised browser discovery timing, direct BLE routing and the FIDO Alliance certification suite still require validation. This environment exposes no Bluetooth adapter.

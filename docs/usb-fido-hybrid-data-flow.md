# USB FIDO HID to phone over hybrid transport

`credentialsd-uhid-hybrid` presents a connected phone to a Linux browser as an
external USB FIDO2 security key. The browser uses its regular WebAuthn and
CTAPHID paths. Linux creates a virtual USB-bus HID device through UHID. On the
phone side, the existing libwebauthn hybrid backend uses either a direct BLE
L2CAP channel or a cloud-assisted WebSocket tunnel.

## Architecture

```mermaid
flowchart LR
    Browser["Browser WebAuthn / CTAPHID"]
    Linux["Linux hidraw / UHID"]
    Frontend["credentialsd-uhid-hybrid (Python)"]
    Daemon["credentialsd raw hybrid mode (Rust)"]
    Hybrid["libwebauthn hybrid session"]
    Relay["WebSocket tunnel relay"]
    Phone["Phone authenticator"]

    Browser <-->|"64-byte FIDO HID reports"| Linux
    Linux <-->|"UHID OUTPUT / INPUT2"| Frontend
    Frontend <-->|"CTAP2 over private Unix socketpair"| Daemon
    Daemon <-->|"CableChannel CBOR API"| Hybrid
    Phone -.->|"BLE proximity advertisement"| Hybrid
    Hybrid <-->|"Optional direct BLE L2CAP"| Phone
    Hybrid <-->|"Default encrypted hybrid traffic"| Relay
    Relay <-->|"Encrypted hybrid traffic"| Phone
```

| Mode | BLE role | CTAP2 data path |
| --- | --- | --- |
| Default | Phone advertisement establishes proximity for the QR session. | End-to-end encrypted hybrid traffic over a relayed WebSocket tunnel. |
| `--ble-local` | Same proximity step. A compatible phone can also offer an L2CAP channel. | Direct BLE L2CAP when offered and connected. The backend uses the WebSocket tunnel if no local channel is offered or its connection attempt fails. |

The direct route carries encrypted hybrid messages over L2CAP. The browser sees
the same virtual USB key in both modes and does not perform BLE discovery or scan
the pairing QR. Neither the D-Bus WebAuthn portal nor the PC/SC frontend is on
the data path.

## Pairing and enumeration

1. In desktop-service mode the launcher opens /dev/uhid as the desktop
   user and registers a FIDO HID descriptor. The browser uses CTAPHID_INIT
   to obtain a channel ID.
2. On authenticatorGetInfo with no live phone session, the Qt dialog asks the
   user to choose **Create passkey** or **Sign in**. The launcher starts
   the Rust child with that QR hint and an inherited socketpair endpoint.
3. The user scans the child's QR. The backend checks BLE proximity, opens
   the hybrid channel and completes the encrypted handshake.
4. The child reads authenticatorGetInfo from the phone. The launcher replies
   to the browser with that response, adapting the transport to USB, capping
   the advertised maximum message size and removing U2F_V2. The browser can
   then proceed on the same phone session.

The explicit terminal and Qt modes pair before registering the HID device.
Neither mode sends a credential creation command for discovery.

## Request and response

1. For registration or authentication, the browser computes
   `clientDataHash` and sends `CTAPHID_CBOR` with a CTAP2 command byte and
   its CBOR body. Linux delivers the browser's HID output reports to the
   launcher as `UHID_OUTPUT` events.
2. The frontend reassembles the reports by CID. It sends the CTAP2 payload to
   the Rust child as an IPC request. The socket frame starts with a four-byte
   big-endian length counting the one-byte tag and the payload. Tags are
   `Q` (QR), `I` (initial getInfo), `C` (request), `R` (response), and
   `X` (cancel). The IPC payload limit is 7,609 bytes.
3. The child wraps the command and encoded CBOR for
   `CableChannel::cbor_send`. libwebauthn handles the handshake, encryption
   and framing on the chosen phone transport. The request retains the
   browser's original hash and any PIN/UV protocol fields. The phone
   performs the authenticator operation and produces any signature.
4. The child's `cbor_recv` returns the phone's status byte and optional CBOR
   body. The child sends both back over IPC. The frontend splits the result
   into `CTAPHID_CBOR` input reports on the original CID and injects them
   with `UHID_INPUT2`. The browser receives the result through hidraw and
   completes the WebAuthn operation.

## Session boundaries

The first accepted CTAP2 request other than `authenticatorGetInfo` binds
the phone session to one CID so another browser channel cannot consume its PIN or
`getNextAssertion` state. The frontend reports `KEEPALIVE(PROCESSING)`
while a command runs. Silent `getAssertion` probes with `up=false` receive
`INVALID_OPTION` locally, and command bytes unsupported by the pinned
libwebauthn command enum receive `INVALID_COMMAND`.

Cancelling or resynchronizing an outstanding phone command tears down the
session. In desktop-service mode the HID device remains available after
disconnect or timeout. A new phone session requires a fresh QR scan.

## Source map

- UHID events, report framing and CID handling. [HID frontend](../uhid/credentialsd_uhid.py)
- Launcher, QR display, IPC client and cached discovery. [Hybrid frontend](../uhid/credentialsd_uhid_hybrid.py)
- Raw CTAP exchange and session lifecycle. [Rust hybrid mode](../credentialsd/src/uhid_hybrid.rs)
- Transport mode selection. [Shared hybrid handler](../credentialsd/src/credential_service/hybrid.rs)
- Proximity, L2CAP selection and WebSocket fallback. [Pinned libwebauthn connection stages](https://github.com/linux-credentials/libwebauthn/blob/efa374d6303eb1ebeff373878fa76736f3d2c308/libwebauthn/src/transport/cable/connection_stages.rs)

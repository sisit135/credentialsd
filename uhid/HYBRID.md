# Original hybrid backend through virtual HID (experimental)

`credentialsd-uhid-hybrid` exposes a connected phone as an external USB FIDO2
security key, through Linux UHID. The browser uses its own WebAuthn/CTAPHID stack;
it needs no credentialsd browser extension or D-Bus portal integration.

Data path:

1. Browser produces CTAPHID/CTAP CBOR, including its original clientDataHash.
2. The Python frontend reassembles CTAPHID on `/dev/uhid`.
3. A private inherited socketpair carries bounded binary frames to
   `credentialsd --uhid-hybrid FD get|create` running as the desktop user.
4. The daemon uses `CableQrCodeDevice` and `CableChannel::cbor_send/cbor_recv`
   from the SAME pinned libwebauthn dependency as the original hybrid handler.
5. The phone's status, authenticatorData, signature, PIN/UV messages and other
   CBOR response bytes return unchanged. Browser-generated hashes are never
   reconstructed from WebAuthn JSON or recalculated by credentialsd.

The raw path bypasses the high-level WebAuthn request adapter, which requires
origin/challenge/clientDataJSON that cannot be recovered from a CTAP hash.
The original D-Bus/GTK frontend still exists for its existing clients. This PoC
uses a terminal QR, not the GTK flow controller. No caBLE crypto, BLE proximity,
tunnel routing, or phone protocol implementation is replaced.

## Run on Arch

Install both split packages from PKGBUILD, then run from a terminal in your
normal desktop session:

```sh
sudo modprobe uhid
sudo udevadm control --reload-rules
sudo udevadm trigger --action=add --subsystem-match=misc --sysname-match=uhid
sudo udevadm settle
sudo systemctl start bluetooth.service
credentialsd-uhid-hybrid
```

Scan the terminal QR with the phone, keep Bluetooth enabled on both devices,
wait for "Phone connected", then select **USB/security key** in the browser.
Select the phone credential and approve with the phone's normal verification.
Use a test account first. For a registration-oriented QR hint:

```sh
credentialsd-uhid-hybrid --hint create
```

### Qt pairing dialog

A Meson installation with `-Duhid_hybrid=true` includes the optional
Qt module. Install system-wide PySide6 (Qt Widgets) and libqrencode
(`libqrencode.so.4`). From your desktop session, run:

```sh
credentialsd-uhid-hybrid --gui
```

Choose **Sign in** or **Create passkey**, select **Show QR code**, then scan it
with your phone. Once the browser can see the virtual key, the dialog replaces
the QR with instructions to select **USB security key**. **Cancel** ends the
session and **Try again** generates a new QR. Pass `--ble-local` to allow direct
BLE with WebSocket fallback.

### Transport and session behavior

The QR hint is advisory in the upstream protocol. It does not restrict later
CTAP commands. Its effect on actual iOS/Android UX still needs hardware testing.
The key appears only after the phone handshake and actual getInfo are received;
starting a browser request before this is equivalent to inserting a key later.
Phones may impose their own short session deadlines, so begin the browser
ceremony promptly after connecting.

The default uses the upstream cloud-assisted hybrid route (BLE proximity plus
encrypted tunnel). To enable the upstream direct BLE option with fallback:

```sh
credentialsd-uhid-hybrid --ble-local
```

This sets `CREDSD_ENABLE_HYBRID_BLE_TRANSPORT=true` in the child; it selects the
same `CloudAssistedOrLocal` behavior as the original daemon. It does NOT force
BLE-only operation. Original OOB working on a phone does not establish that
the new USB-facing flow works on that phone/browser combination.

Use Ctrl+C to stop. A disconnect, CTAPHID cancellation, resynchronisation of an
active command, transport error, command timeout (120 s), or backend idle timeout
(300 s) ends the phone session and removes the virtual key. Run again and scan a
new QR. No automatic reconnect, remembered-phone store, or always-present key is
implemented in this PoC. No need to start the PC/SC bridge service for hybrid.

## Discovery, isolation and limits

* The phone's real getInfo is cached for that tunnel. Only transports (`usb`),
  maxMsgSize (capped at 7609) and unsupported U2F version advertising are adapted.
  This avoids interrupting getNextAssertion/PIN state with probing commands.
* Raw makeCredential, getAssertion, clientPIN and other commands supported by
  the pinned libwebauthn enum are forwarded. Unknown commands return INVALID_COMMAND.
* Silent getAssertion (`up=false`) is rejected with INVALID_OPTION without
  contacting the phone, because upstream hybrid does not support preflight.
  Browser behavior after this rejection needs end-to-end testing; the bridge
  never invents a NO_CREDENTIALS response to an unsupported probe.
* The first non-getInfo CTAP command binds the tunnel to one HID CID. Another
  CID cannot access its getNextAssertion or PIN state. Discovery alone does not
  claim the session. After cancellation the tunnel is discarded, so delayed
  responses cannot satisfy a subsequent request.
* KEEPALIVE reports PROCESSING; the upstream raw channel does not expose a
  reliable UP_NEEDED status. There is no emulated touch, PIN, biometric or UV.
* The frontend opens UHID as the desktop user. The child inherits only its
  private IPC socket.
* Virtual identity is VID ffff / PID c0d2 / serial credentialsd-hybrid. udev
  grants the active local session access to that hidraw node, and native
  credentialsd discovery filters its own virtual identity to prevent loops.
* QR/CTAP data is not logged by the code. The launcher requires a terminal, and
  Rust trace logging is disabled in this mode. Terminal scrollback still contains
  the temporary QR, just as any displayed pairing code would.

This is an external authenticator: platform-only requests and conditional
autofill are outside the PoC. Sandboxed browsers additionally need HID access.
The following acceptance tests remain to be run on actual hardware:

| Backend / browser | Registration | Authentication | UV | Cancel / reconnect |
| --- | --- | --- | --- | --- |
| iOS / native Firefox | Pending | Pending | Pending | Pending |
| iOS / native Chromium | Pending | Pending | Pending | Pending |
| Android 17 / Brave 157.1.99.55 on Arch x86_64 / GMS FIDO with OPA Key | Persistent Android KeyStore enrollment passed (user-reported) | Pending | Pending | Pending |
| Android / native Firefox | Pending | Pending | Pending | Pending |
| Android / native Chromium | Pending | Pending | Pending | Pending |
| Direct BLE option on supported phone | Pending | Pending | Pending | Pending |

Also test excludeCredentials, a large allowCredentials list, getNextAssertion,
unsupported silent preflight, two simultaneous browser clients, phone lock,
Bluetooth loss, terminal closure, and hidraw permission removal on logout.

For diagnosis, record the package version, phone OS, browser packaging/version,
whether "Phone connected" appeared and whether `fido2-token -L` lists
`credentialsd Hybrid FIDO Bridge`. Do not capture the QR or credential payloads.

## Browser-initiated desktop service

The opt-in user service creates the virtual HID device at graphical login.
CTAPHID INIT assigns a channel immediately. The first authenticatorGetInfo
request opens the Qt operation chooser. Choose **Create passkey** or **Sign
in**, then scan the QR. The bridge returns the connected phone's actual
capabilities, with the usual USB transport adaptation. No credential is created
during discovery. Browsers and diagnostic HID clients can query capabilities
before presenting a security-key choice.

The bridge reuses the discovered session for the ceremony and expires it after
30 seconds of inactivity. If the browser sends a create or sign-in command
directly using cached discovery, that command provides the QR hint. Close the
dialog to cancel. The HID device stays available after the phone session ends.
Silent assertion probes return INVALID_OPTION. PIN/UV setup and subsequent
assertions remain bound to the channel that started the operation.

### One-time setup on Arch

The user unit runs as your desktop account. The hybrid package grants the active
local user access to /dev/uhid via udev. Other processes running as that user
can also create virtual HID devices. The service needs no sudoers entry.
If you added a dedicated rule for the previous release, remove that grant.

From the desktop session, close any manual bridge first and run:

```sh
sudo modprobe uhid
sudo systemctl start bluetooth.service
sudo udevadm control --reload-rules
sudo udevadm trigger --action=add --subsystem-match=misc --sysname-match=uhid
sudo udevadm settle
systemctl --user daemon-reload
systemctl --user enable --now credentialsd-hybrid-browser.service
journalctl --user -u credentialsd-hybrid-browser.service -f
```

A desktop that manages graphical-session.target should export the display
environment to the user service manager. For a custom session, import the
active DISPLAY or WAYLAND_DISPLAY and XAUTHORITY with
`systemctl --user import-environment` followed by the relevant variable names.
Start the service from that session after the import.

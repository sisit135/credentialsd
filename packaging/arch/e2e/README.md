# Firefox end-to-end test on Arch Linux

Use a native Arch Firefox desktop session, a Bluetooth LE adapter and a
physical phone with a passkey provider that supports FIDO hybrid. Start with
the default WebSocket-backed hybrid mode so both devices need internet access.
Use a test username on the public demo site. This package conflicts with
`credentialsd` and `credentialsd-uhid` because they install some of the same
paths. Use a dedicated test host or resolve those conflicts before installing.

## Build and setup

From this directory, as your normal user on Arch Linux:

```sh
makepkg --cleanbuild --syncdeps --install
sudo modprobe uhid
sudo systemctl start bluetooth.service
sudo udevadm control --reload-rules
sudo udevadm trigger --action=add --subsystem-match=misc --sysname-match=uhid
sudo udevadm settle
```

The package builds the pinned daemon and Qt MVP from checked patches.
Its build checks cover software protocols and a Qt-to-ZBar QR round trip.
The freshly created hidraw node uses the installed udev rule to grant access
to the active desktop session. Enable Bluetooth on the computer and phone.

## Register in Firefox

1. Open [WebAuthn.io](https://webauthn.io/) in Firefox. Enter a unique test
   username. Under **Advanced Settings → Registration Settings**, choose
   **Attachment → Cross-Platform**, **Discoverable Credential → Required**,
   and **User Verification → Required**. If setting a registration hint,
   choose **Security Key**.
2. Start the bridge from a terminal in that same desktop session.

   ```sh
    credentialsd-uhid-hybrid --gui --verbose
   ```

3. In the Qt dialog choose **Create passkey**, select **Show QR code** and
   scan the Qt QR with the phone. Wait for **Phone connected**. In a second
   terminal, run `fido2-token -L` as your normal user and look for
   `credentialsd Hybrid FIDO Bridge` or the newly appearing hidraw node.
4. Click **Register** promptly. If Firefox offers a choice, choose the
   external security key path. Approve creation and complete verification on
   the phone. Pass when WebAuthn.io reports successful registration.

## Authenticate in Firefox

1. End the bridge session. Start a fresh session the same way, choose
   **Sign in** in Qt, and scan its new QR. Wait for **Phone connected**.
2. Keep the same Firefox profile and the same WebAuthn.io username. Under
   **Authentication Settings**, select **User Verification → Required**.
   Click **Authenticate**, choose the external key if prompted, and
   approve on the phone. Pass when WebAuthn.io reports successful
   authentication for that username.
3. Cancel another session and confirm the virtual hidraw device disappears.
   Repeat both ceremonies with `--ble-local` if testing the optional BLE
   route. A successful ceremony with that flag alone does not prove direct
   BLE was chosen because WebSocket fallback is enabled.

Record the Firefox version, phone OS, whether the virtual key appeared, and
the first failed step or exact demo error. If Firefox offers its own pairing
QR, return to external key selection. Scanning Firefox's QR exercises the
browser's hybrid implementation rather than this bridge. Keep QR contents
and credential data out of the test report.

## Linux ID control run and diagnostics

Run Linux ID separately on the same Arch machine, with a working TPM
and an active desktop session. Use the [Yubico WebAuthn demo](https://demo.yubico.com/webauthn-technical/registration)
to register and authenticate using Firefox's external security key path.
Choose preferred user verification if Linux ID is using its default
pinentry mode. Run `fido2-token -L` as the desktop user and confirm
the Linux ID device appears. Stop Linux ID before running the
same Firefox check with the hybrid bridge, so only one virtual key is
available. Use a separate credential for each control run.
[Linux ID setup and test instructions](https://github.com/matejsmycka/linux-id/blob/5c183b1/README.md)

The systemd user service journal covers the D-Bus daemon. The Qt
launcher starts its own child and emits diagnostics to its terminal.
With `--verbose`, look for pairing, receipt of the phone's capabilities,
creation of the virtual USB key, and the first CTAPHID INIT. Close
diagnostic clients such as `fido2-token` before using this last milestone
to check Firefox discovery. To capture these messages in the journal,
pipe the GUI launcher's output to systemd-cat:

```sh
     credentialsd-uhid-hybrid --gui --verbose 2>&1 | systemd-cat -t credentialsd-hybrid
journalctl -t credentialsd-hybrid -f
```

If the launcher reports UHID creation but the desktop user cannot list
the key, locate the hidraw device whose HID parent is
`0003:FFFF:C0D2.*`. Run `udevadm info --query=property --name=/dev/hidrawN`
on that node and look for `uaccess` in the tags. Install the new rule,
reload rules, and close and recreate the Qt session before checking
again. The Linux HID driver exposes `HID_UNIQ` in its uevent. The
corrected rule uses the parent kernel name, which encodes bus, vendor
and product.

## Browser-first acceptance

Enable the desktop service using the installed
/usr/share/doc/credentialsd/uhid/HYBRID.md. Start without a phone connection.
In Firefox or Brave, start registration and choose the external security key
if prompted. When discovery opens Qt, choose **Create passkey**, scan the QR
and approve on the phone. For a sign-in discovery query choose **Sign in**.
Cancel a pairing, then retry in the browser and verify the hidraw node remains.
Device-list tools can trigger the same capability discovery, so close them
before measuring the browser flow.

For a first browser-first sign-in test, register a discoverable credential,
then clear the username and click Authenticate on WebAuthn.io. This exercises
a getAssertion without an allow-list. Also test username-based sign-in
separately. Firefox versions that silently filter a non-empty allow-list may
stop before sending an interactive request, since this frontend cannot query
a disconnected phone silently. Record which flow and Firefox version you used.

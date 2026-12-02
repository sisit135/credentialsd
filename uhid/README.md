# credentialsd UHID frontend (experimental)

The separate `credentialsd-uhid-hybrid` command now exposes the original
credentialsd phone/OOB backend through HID. See [HYBRID.md](HYBRID.md) for its
architecture, terminal pairing, privileges and limitations. The rest of this
document describes the older, independent PC/SC mode.

This adds a **PC/SC FIDO2 security-key transport** to credentialsd's source
distribution. It uses the same architectural idea as
[token2-fido-bridge](https://github.com/token2/token2-fido-bridge), inspected at
`408cf5419d80047147103cd6de85c204f23d6557`.
The implementation is original Python code; PC/SC/APDU exchange is delegated to
Yubico's maintained `python-fido2` library, not copied from the C++ PoC.

## Architecture and scope

```mermaid
flowchart TD
  B[Unmodified WebAuthn browser] --> H[Kernel HID and UHID]
  H --> U[credentialsd-uhid]
  U --> P[python-fido2 PC/SC transport]
  P --> C[FIDO2 smartcard or NFC key]
```

The existing credentialsd JSON/D-Bus portal and GTK UI remain a separate native
application path. **This is an additional provider frontend, not an adapter to
the existing JSON portal.** A CTAP request contains `clientDataHash`, not the
original `clientDataJSON`, challenge or browser origin. Recovering those bytes
from the hash is impossible. Fabricating an origin/challenge would invalidate
signatures or undermine origin validation; this bridge does neither.

The browser validates origin/RP ID and constructs client data. The card still
stores keys, checks PIN/UV/UP, signs the original client-data hash, and implements
CTAP extensions. Browser-provided PIN protocol messages pass through directly.
No private keys or PINs are stored by this service. PIN entry is the browser's
security-key UI, not credentialsd-ui.

## Compatibility boundaries

| Target | Expected behavior | Validation in this delivery |
| --- | --- | --- |
| Native Linux Firefox with WebAuthn/HID | External security-key path | Needs hardware/browser testing |
| Native Chromium, Chrome, Brave, Edge, Vivaldi with WebAuthn/HID | External security-key path | Needs hardware/browser testing |
| Other Linux browsers with CTAP2/HID WebAuthn support | Same standard transport | Needs per-browser testing |
| Flatpak/Snap browser | Requires its sandbox to expose the virtual hidraw node | Not validated; uaccess alone does not grant sandbox permissions |
| Platform-only requests (`authenticatorAttachment: "platform"`) | External key is ineligible | Intentionally unsupported |
| Conditional/autofill passkey UI | Browser-specific; no guarantee of discovery | Not validated |
| CTAP1/U2F-only keys or clients | NMSG is advertised; MSG is rejected | Intentionally unsupported |
| Software/TPM passkey storage, phone/hybrid provider via credentialsd | Not supplied by this PC/SC bridge | Out of scope of this patch |
| Non-Linux browsers | UHID is Linux-specific | Unsupported |

This cannot honestly guarantee **every browser**. It avoids browser changes and
extensions for browsers that already implement the standard external-key path.
The PoC's upstream report of Chromium and Snap Firefox testing is evidence for
the architectural approach, not a test result for this implementation.

## Implementation details

* Fixed 64-byte FIDO report descriptor, bounded 7609-byte messages, 128
  continuation packets, bounded channel allocation, fragment timeouts and
  sequence validation.
* One card operation at a time. Another channel receives CHANNEL_BUSY, including
  while the first channel is still sending fragments. INIT is supported on the
  broadcast channel and for resynchronisation of allocated channels.
* CANCEL is channel-bound and has no HID response. It signals the PC/SC backend
  while the main loop continues to process reports. A resynchronised operation
  cannot send a stale final response onto a new transaction.
* Keepalive status is forwarded and repeated every 100 ms while a command is
  pending, even if the card only announces changes of status.
* Command deadline (120 seconds by default) requests cancellation; a command
  still blocked 5 seconds later terminates the service. A 30-second systemd
  watchdog also covers blocked card discovery/probing. A single synchronous
  PC/SC driver call cannot be forcibly interrupted safely from a Python thread;
  process termination is the hard stop.
* The virtual key exists only while a CTAP2-capable card is connected. Idle
  removal checks happen every 500 ms; operation errors also remove the device.
  Idle checks call `SCardStatus` through pyscard's `getATR`, not `getInfo`, to
  avoid changing the authenticator's stateful getNextAssertion sequence.
* `getInfo` transport is changed to `usb` and maxMsgSize is capped at 7609.
  `U2F_V2` is removed from versions because this frontend does not implement MSG.
  The AAGUID and security capabilities are preserved. All non-getInfo responses
  pass through unchanged, including CTAP error status bytes.
* Identity is local VID `ffff`, PID `c0d1`, uniq `credentialsd-pcsc`; it is not
  a claim to own an assigned USB VID. credentialsd's native HID provider skips
  this exact tuple to avoid duplicate card discovery via the virtual USB path.
* One service instance, one selected card. If several readers exist, select one
  with `--reader`. Do not run token2-fido-bridge and this bridge on the same card,
  or concurrently operate that card through the native credentialsd NFC path.

## Build and install on Arch Linux

The accompanying PKGBUILD pins credentialsd v0.3.1 to commit
`861e04c504aa10debff7648a16ff5e3adc94bbf0`. It builds two packages:

* `credentialsd`: existing daemon and UI, with the virtual-key exclusion.
* `credentialsd-uhid`: optional PC/SC bridge, service, module-load and udev files.

The recipe disables the experimental browser extensions. It does not install
an extension, change browser settings, enable a service, or modify the browser.
Build as a regular user, never with sudo:

```bash
sudo pacman -S --needed base-devel git
makepkg -s
sudo pacman -U ./credentialsd-0.3.1-2-*.pkg.tar.zst \
  ./credentialsd-uhid-0.3.1-2-*.pkg.tar.zst
sudo modprobe uhid
sudo udevadm control --reload-rules
sudo systemctl enable --now pcscd.socket credentialsd-uhid.service
```

If a dependency is not available from the configured repositories, install it
through the usual Arch/AUR workflow first; this recipe does not run an AUR
helper. Module loading and service enabling are explicit administrator actions.
The `uhid` module-load file takes effect on subsequent boots.

Read-only diagnostics:

```bash
systemctl status credentialsd-uhid.service
journalctl -u credentialsd-uhid.service -n 50 --no-pager
ls -l /dev/uhid /dev/hidraw*
```

To select a reader, use `sudo systemctl edit credentialsd-uhid.service`:

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/credentialsd-uhid --reader "Reader name substring"
```

Then `sudo systemctl restart credentialsd-uhid.service`.
This is a root system service because `/dev/uhid` lets the holder create arbitrary
HID devices. It deliberately keeps `/dev/uhid` root-only; it never sets mode 0666
or gives a desktop user general UHID access. Its device allowlist contains only
`/dev/uhid`; PC/SC goes through pcscd's Unix socket. The udev rule grants
seat-based `uaccess` only to this virtual **hidraw** device. Remote/headless
sessions without an active seat may require a separately reviewed ACL.

Manual debug mode (after stopping the service):

```bash
sudo systemctl stop credentialsd-uhid.service
sudo install -d -m 700 /run/credentialsd-uhid
sudo /usr/bin/credentialsd-uhid --reader "Reader name substring"
```

## Acceptance tests on the target machine

1. With no card: no virtual key in `fido2-token -L` (from Arch `libfido2`).
2. Insert a FIDO2 card: one virtual key appears and its hidraw node is accessible
   to the active desktop user. Remove it: it disappears within about 500 ms
   while idle. A blocked command may instead require its cancellation deadline.
3. In native Firefox, open https://webauthn.io, select the security-key flow,
   register, then authenticate. Repeat in a separate profile of each Chromium
   browser. Keep the card on the reader until the operation finishes.
4. Repeat with residentKey required and userVerification required, if the real
   card supports these features. Test incorrect PIN and a later correct PIN;
   never treat a successful mock test as evidence that physical UV works.
5. Cancel in the browser during a touch/PIN wait. The command must end without a
   second concurrent PC/SC call. Register/authenticate again afterwards.
6. Unplug the reader or remove the card during a command. Check removal and
   reconnect behavior, then authenticate with the same credential again.
7. Test excludeCredentials, a wrong RP ID, getNextAssertion with several accounts,
   multiple tabs, and a separate native USB key connected at the same time.
8. For a sandboxed browser, inspect its actual hidraw/u2f permissions and repeat
   these tests. This package does not silently grant broad device permissions.

Local regression tests do not need UHID, root, pcscd or a card:

```bash
PYTHONPATH=uhid python3 -m unittest discover -s uhid/tests -v
```

`python-fido2` is required for the independent HID/CTAP client test and CBOR
encoding. Runtime additionally needs `python-pyscard`, `pcsclite` and `pcscd`.

## Removal

```bash
sudo systemctl disable --now credentialsd-uhid.service
sudo pacman -R credentialsd-uhid
sudo udevadm control --reload-rules
```

Disabling/uninstalling the bridge does not delete credentials on the real card.
Revert/reinstall the unpatched credentialsd package if the native HID exclusion
is no longer wanted.

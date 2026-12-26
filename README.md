# Passwords

The passwords of SplashOS, written in Rust with GTK 4 and libadwaita. It
brings the logins of your password managers together in one app, and hands
them out when an app asks for a password.

- **Password managers**: Bitwarden (also Vaultwarden and servers of your own),
  1Password, Proton Pass, Passbolt, and KeePass files. They are connected in Settings,
  under Accounts. Nothing is changed in them; new logins are kept here.
- **The keyring of the system** (`org.freedesktop.secrets`, and the Secret
  portal for Flatpaks): browsers, mail apps, Git and others keep their
  passwords here.
- **When an app asks for a login that a manager has**, a window shows which
  ones fit, and you choose. The app gets only that one.
- **A right click on a field to sign in with**, or for a one-time code, in any
  app: "Passwords…" in the menu there opens the search, with the logins for that
  site or app first, and the one you choose is typed in. The shell finds the
  field (`src/handles/logins.rs` there); Surf has it in its own menu.
- **Super+P** anywhere: search a login, and it is typed in the app you are in.
  Enter types the password, Shift+Enter the user name too, with a Tab between.
- **One-time codes**, so no other authenticator app is needed: all of them are
  under Codes, also those of the password managers. Add one from a QR code on
  the screen, in front of the camera or in a picture, or type its key.
  `otpauth:` links open here.
- **Moving from Google Authenticator**: its export, also when that is several
  QR codes. **From Microsoft Authenticator**: that has no export, so a guide
  shows how each account gets a new code for here.

Codes that change with a counter (HOTP) do not work, and neither do the
messages where you choose or type a number, or press Approve: Google and
Microsoft send those only to their own apps. The guides show how to sign in
with a code instead. For 1Password and Passbolt a code is only known once its
login is opened, so those are not in the list of codes.

`splash-passwords` opens the window, `--pick` the search, `--lock` locks, and
`--service` only runs the services (D-Bus starts it when needed).

## How it is kept

In `~/.local/share/splash-passwords/vault.json`, with a password of its own:
Argon2id (64 MiB) makes the key that opens a random one, and that encrypts
everything with XChaCha20-Poly1305. Outside of it are only salted hashes, to
tell an app that something is there while it is locked, and `managers.json`
with the names of the connected managers for Settings.

Without the password it cannot be opened, also not by us. It does not open by
itself when you log in. It locks when it is not used for a while, and its
memory cannot be read by other programs of the user.

What signs in to a manager is in the vault too. For Bitwarden that is the key
of its session, for 1Password the password (its sessions last half an hour),
for a KeePass file its password, and for Passbolt the private key of the
recovery kit with its passphrase.

## The tools of the managers

Bitwarden, 1Password, Proton and Passbolt have official command line tools. The one that
is needed is downloaded from its maker when a manager is connected, checked
against the SHA-256 in `src/managers/tools.rs`, and removed with the last
account that uses it. KeePass files are read by the
[keepass](https://crates.io/crates/keepass) crate.

Proton's tool needs a paid Proton plan. 1Password and Proton Pass follow their
documentation, but have not been tried with real accounts yet.

Passbolt was tried with a server of version 5.14. Its passwords are read one by
one when they are needed, as it writes down who read which. When it asks for
two-factor codes, the key of an authenticator app is needed: its tool signs in
anew each time. YubiKey and Duo do not work there.

| File | What |
|------|------|
| `src/vault.rs` | the encrypted file |
| `src/core.rs` | open, locked, syncing |
| `src/managers/` | the password managers and their tools |
| `src/keyring.rs` | the Secret Service and the Secret portal |
| `src/client.rs` | which app is asking |
| `src/control.rs` | what Settings uses to connect managers |
| `src/ask.rs` | the windows that ask |
| `src/offer.rs` | the menu at a field |
| `src/picker.rs`, `src/typing.rs` | Super+P |
| `src/window.rs` | the app |
| `src/authenticator.rs` | adding codes, and the guides for other apps |
| `src/codes.rs` | what the QR codes say, also those of Google Authenticator |
| `src/qr.rs`, `src/screen.rs` | finding QR codes in pictures; pictures of the screen |

## Building

```sh
cargo build --release
```

Needs GTK 4.12+, libadwaita 1.5+ and gtk4-layer-shell. On SplashOS that
libadwaita is [SplashAdwaita](https://github.com/MVDW-SplashOS/SplashAdwaita).

`packaging/` is the SplashBuilder recipe. `.github/workflows/package.yml`
publishes the source tarball with the vendored crates as `v<version>`.

## Tests

```sh
cargo test --lib
env -u WAYLAND_DISPLAY GDK_BACKEND=x11 xvfb-run -a dbus-run-session cargo test --test gui
PYTHON=python3 cargo test --test keyring     # needs secretstorage
tests/export.py                              # makes the QR codes of tests/gui.rs
tests/managers.sh …                          # a real Vaultwarden, see the file
```

`SPLASH_SHOTS=<dir>` saves pictures of the windows. The scenario `screen` of the
GUI test needs a Wayland compositor with wlr-screencopy, and is skipped under
Xvfb. `SPLASH_CAMERA_PICTURE=tests/qr.jpg` makes that file the camera.

## License

GPL-3.0-or-later.

# splash-passwords - SplashOS Passwords. Needs gtk4, splash_adwaita and
# gtk4_layer_shell.
# Crates are vendored in the release tarball: offline build.
# Runtime tools: curl and bsdtar (the tools of the password managers, which
# come from their makers when one is connected).
export CARGO_HOME="$PWD/.cargo-home"
cargo build --release --offline

install -v -D -m755 target/release/splash-passwords /usr/bin/splash-passwords
install -v -D -m644 data/com.splashos.Passwords.desktop /usr/share/applications/com.splashos.Passwords.desktop
install -v -D -m644 data/com.splashos.Passwords.svg /usr/share/icons/hicolor/scalable/apps/com.splashos.Passwords.svg
# the keyring of the system, and the Secret portal for Flatpaks
for s in com.splashos.Passwords org.freedesktop.secrets org.freedesktop.impl.portal.desktop.splashpasswords; do
    install -v -D -m644 data/$s.service /usr/share/dbus-1/services/$s.service
done
install -v -D -m644 data/splashpasswords.portal /usr/share/xdg-desktop-portal/portals/splashpasswords.portal

# an older cache would hide the icon
gtk4-update-icon-cache -qtf /usr/share/icons/hicolor
# otpauth: addresses
update-desktop-database -q /usr/share/applications

# Installers

```sh
scripts/release.sh v0.1.1      # programs for all systems, in dist/
scripts/installers.sh v0.1.1   # deb, rpm, MSI, macOS app and SHA256SUMS
e2e/packages_test.sh           # installs, updates and removes the Linux packages
```

| System | File | Install |
|---|---|---|
| Debian, Ubuntu | `lockdown_VERSION_amd64.deb` | `sudo apt install ./lockdown_VERSION_amd64.deb` |
| Fedora, RHEL | `lockdown-VERSION-1.x86_64.rpm` | `sudo dnf install --no-gpgchecks ./lockdown-VERSION-1.x86_64.rpm` |
| Windows 10, 11 | `lockdown-VERSION-x64.msi` | Double-click, or `msiexec /i FILE /qn` from Intune or a group policy |
| macOS 13 or newer | `Lockdown-VERSION-arm64.zip` (Apple chips), `-amd64.zip` (Intel) | Unpack, move `Lockdown.app` to Applications |

## For a person

Start **Lockdown** from the menu. The first time, the browser asks for the join token and a new passphrase.
Afterwards the same icon opens the console. No terminal and no admin rights are needed.

The app runs without a network interface: the console reaches everything, other programs go through
`lockdown ssh`, `lockdown psql` and the like, or through a proxy with `lockdown app --proxy 127.0.0.1:1080`.
On Linux, `sudo lockdown up` as a service gives all programs access instead. Don't use both for one person's identity.

| | Start at login | Stop | State and log |
|---|---|---|---|
| Linux | `systemctl --user enable --now lockdown-app` | `systemctl --user stop lockdown-app` | `~/.config/lockdown` |
| Windows | Put a shortcut to `lockdown-app.exe --background` into `shell:startup` | Task manager | `%AppData%\lockdown` |
| macOS | System Settings, General, Login Items | Activity Monitor | `~/Library/Application Support/lockdown` |

The command line is `C:\Program Files\Lockdown\lockdown.exe` on Windows, which isn't added to PATH. On macOS link it once:
`sudo ln -s /Applications/Lockdown.app/Contents/MacOS/lockdown-app /usr/local/bin/lockdown`

## Confined agents on Ubuntu

Ubuntu 23.10 and newer let a program build walls around another one only if it has an AppArmor profile. The package installs
one for `/usr/bin/lockdown`. If you put the program elsewhere, copy [linux/apparmor](linux/apparmor) to `/etc/apparmor.d/lockdown`,
change the path in it and run `sudo apparmor_parser -r /etc/apparmor.d/lockdown`. Other systems don't need this.

## For a server

The Linux packages bring the services `lockdown` (node or gateway) and `lockdown-control`. Neither starts by itself.
Join once with `sudo lockdown up --token-file FILE`, stop it with Ctrl+C, then `sudo systemctl enable --now lockdown`.
An update restarts what was running. Removing the package keeps `/var/lib/lockdown`: revoke the device first, then delete it.

## Signing

**Nothing here is signed.** Compare `SHA256SUMS` over a channel you trust. Before you hand installers to other people, sign them:

- **macOS:** without a signature Gatekeeper refuses the app. With an Apple developer account, run on a Mac:
  `packaging/macos/sign.sh dist/Lockdown-VERSION-arm64.zip "Developer ID Application: NAME (TEAM)" com.example.lockdown.desktop`
- **Windows:** SmartScreen warns. Sign the MSI with `signtool` or `osslsigncode` and a code signing certificate.
- **Linux:** sign the repository or the packages with your GPG key (`debsigs`, `rpmsign`).

Keep every signing key out of this repository. The same source, tag and Go version give the same bytes,
except for the MSI, which carries a new ID each time.

## What was tested

- Debian 13 and Fedora: install, update, remove. Control server and gateway as real services under systemd.
- The MSI under Wine: silent install, start menu entry, the program, the page to join, removal.
- The app itself in the end-to-end test, on Linux, as a user without rights.
- The AppArmor profile compiles with the parser of Ubuntu 24.04. A kernel that enforces it wasn't available.
- **Not tested:** a real Windows, macOS, ARM packages, confined agents on a real Ubuntu desktop.

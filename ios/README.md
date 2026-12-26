# The iPhone app

It does what the [phone page](../README.md#approvals-from-a-phone) does: show waiting requests, approve or deny
with Face ID, stop your own agents. A gateway must already serve the page. The app needs nothing
else from the server.

| | Page on the home screen | App |
|---|---|---|
| Works today without a Mac | Yes | No |
| Key | Passkey, synced through iCloud Keychain | In the Secure Enclave of this phone, never copied |
| Confirmed by | Face ID, or the passcode | Face ID or Touch ID only. A newly added face ends the key |
| A captured gateway | Can use a touch for something else behind the same gateway tag | Can't. The app checks that the statement is exactly your choice before it asks for the face |
| Notifications | Work without an account | Need a key from your Apple developer account on the gateway |

In both, the text of a request comes from the gateway, so a captured gateway can show a false text.

## Build and install

You need a Mac with Xcode 26 or newer, an iPhone with iOS 18 or newer, and a developer account.

1. Get the code and name your team. Both values stay on your Mac, git ignores the file:

   ```sh
   git clone https://github.com/adamdekan/lockdown && cd lockdown/ios
   cat > Local.xcconfig <<END
   DEVELOPMENT_TEAM = YOUR_TEAM_ID
   PRODUCT_BUNDLE_IDENTIFIER = com.example.lockdown
   END
   open Lockdown.xcodeproj
   ```

   The team ID is at developer.apple.com under Membership details. Use a bundle identifier of your own.
2. In Xcode, sign in under Settings, Accounts. Xcode then creates certificate and profile itself.
3. Connect the iPhone, switch on Developer Mode on it (Settings, Privacy & Security), choose it at the top and press Run.
4. In the console at your computer, open Settings, choose "Add phone", and scan the code in the app.
   Compare the code on both screens and sign. An admin accepts the phone under People.

For colleagues, choose Product, Archive in Xcode and hand it out through TestFlight.

If your gateway uses a certificate of a private CA, install and trust that CA on the iPhone first.

## Notifications

At developer.apple.com, create a key for the Apple Push Notifications service. Put the `.p8` file on the gateway,
never into this repository, readable only by the user that runs Lockdown. Next to it, `apns.json`:

```json
{"key_file": "AuthKey.p8", "key_id": "KEY_ID", "team_id": "YOUR_TEAM_ID", "bundle_id": "com.example.lockdown", "sandbox": true}
```

Start the gateway with `--phone-apns apns.json`. `sandbox` is `true` for builds that Xcode installs, `false` for TestFlight.
Apple learns that something waits and when, never what.

## What was tested, and what wasn't

- `LockdownKit` holds everything that decides what gets signed. Its unit tests pass on Linux, and the
  same code was added as a phone to a real gateway, signed in, approved, denied and stopped an agent.
- The notifications were tested against a stand-in for Apple's service.
- The whole app compiles with Xcode 26 on a Mac at GitHub, without signing. Start that check by hand under
  Actions, "iPhone app". It costs macOS minutes of the repository's owner.
- **Not tested:** the screens, the camera, Face ID and the Secure Enclave, signing, TestFlight. That needs a Mac and an iPhone.

The app knows one gateway at a time. It has no VPN and opens no sessions.

## Work on it

```sh
swift test --package-path LockdownKit       # on a Mac, or on Linux with Swift 6
swift build --package-path LockdownKit --static-swift-stdlib --product lockdown-phone   # Linux only
LOCKDOWN_PHONE=PATH_TO/lockdown-phone sudo -E python3 ../e2e/run.py                     # includes the step with this code
```

`project.rb` writes the Xcode project. Run it after you add a file.

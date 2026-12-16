# Sideloading, Signing, and Installation Guide (FlashPort M0)

## Scope & Distribution Model
- **App Store distribution is NOT required** for FlashPort.
- FlashPort is developed on Windows 11, compiled and unit-tested on GitHub Actions macOS runners, and intended for **sideloading** onto a physical **iPhone 16 Plus** without purchasing a paid Apple Developer Program membership.
- **The CI artifact (`FlashPort-Unsigned.ipa`) is unsigned.** It contains `Payload/FlashPort.app` compiled for `iphoneos` (`arm64`) with no code signature or provisioning profile.
- **An unsigned IPA is NOT directly installable on a non-jailbroken iPhone.** A valid signing identity and matching provisioning arrangement must be applied separately before iOS will install and launch the app.

---

## 1. Free Personal Team Signing & Constraints

Apple allows a free Apple Account (**Personal Team**) to sign self-built or sideloaded apps for personal testing when the app uses only standard capabilities allowed for free accounts. FlashPort M0 uses only public document-picker and security-scoped URL APIs (`UIDocumentPickerViewController`, `NSFileCoordinator`, `CryptoKit`) and defines no paid-only entitlements.

### Known Free Personal Team Limitations
| Constraint | Free Apple Account Limit | Practical Impact on FlashPort M0 |
| :--- | :--- | :--- |
| Provisioning expiration | **7 days** | The app stops launching after 7 days until refreshed/re-signed. |
| Active sideloaded apps | **Up to 3 apps** per device | Cannot exceed 3 concurrently installed sideloaded apps. |
| App ID registrations | **10 App IDs per 7-day rolling window** | FlashPort M0 uses 1 bundle ID (`com.flashport.app`) and no extensions. |
| Device setup | Developer Mode & Certificate Trust | Requires enabling iOS Developer Mode and manually trusting the certificate in Settings. |

---

## 2. Candidate Signing & Sideloading Routes (Require Independent Verification)

GitHub Actions cannot connect over USB to your iPhone 16 Plus, and signing credentials (certificates, `.p12` keys, `.mobileprovision` files, or Apple Account passwords) must **never** be committed to the repository or added to CI.

The following external signing routes are candidates for signing `FlashPort-Unsigned.ipa` outside CI. **None of these routes have been executed against FlashPort M0 yet; compatibility with `FlashPort-Unsigned.ipa` and iPhone 16 Plus (iOS 18+) must be independently verified:**

| Route | How It Works (General) | Requirements & Unverified Questions to Check |
| :--- | :--- | :--- |
| **AltStore / AltServer** | Uses a free Apple Account via a desktop companion (Windows/macOS) to sign and refresh IPAs over USB/Wi-Fi. | Requires desktop AltServer + Apple iTunes/iCloud drivers on Windows 11; subject to 7-day expiry and 3-app limit (AltStore itself counts as 1 app). Verify current iOS 18+ / iPhone 16 Plus compatibility and whether any bundle ID rewriting is needed. |
| **SideStore** | On-device re-signing/refreshing fork of AltStore using a Wi-Fi loopback VPN and an initial device pairing file. | Requires initial PC setup to install SideStore and generate a pairing file; subject to free Apple Account 7-day / 3-app limits. Verify pairing-file generation on Windows 11 and compatibility with iOS 18+. |
| **Impactor (formerly PlumeImpactor / `plumesign`)** | Cross-platform desktop GUI/CLI tool (Windows/macOS/Linux) for signing IPAs with an Apple Account or managing pairing files. | Verify the current release supports Windows 11, iPhone 16 Plus iOS version, and signs `FlashPort-Unsigned.ipa` cleanly without modifying required bundle metadata. |
| **ArcticSign (existing user certificate)** | Third-party certificate/provisioning workflow (`.p12` + `.mobileprovision`) used with a compatible IPA signer. | **Owning an ArcticSign certificate does NOT by itself establish compatibility.** Before relying on it, independently verify: (1) whether the certificate and `.mobileprovision` are currently active and unrevoked; (2) whether the profile matches your iPhone 16 Plus UDID; (3) whether the profile allows `com.flashport.app` or requires rewriting the bundle ID during signing; (4) which signer tool accepts your certificate format; and (5) iOS trust/verification behavior (such as PPQ checks) on your device. |
| **Xcode Personal Team (macOS)** | Official Apple route if you have temporary access to a Mac with Xcode. | Requires opening `FlashPort.xcodeproj`, selecting a Personal Team, updating the bundle ID if needed, and running directly over USB (7-day expiry still applies). |

---

## 3. Why Certain Tools/IPAs Fail to Install (Checklist Before Testing)
If a chosen signing route fails during installation or launch, check:
1. **Unsigned binary:** Confirm you actually signed `FlashPort-Unsigned.ipa` rather than attempting to install the raw CI output.
2. **Bundle ID conflict:** `com.flashport.app` may already be claimed globally under Apple's App ID namespace; most sideloaders rewrite or suffix the bundle ID automatically, or you can override `PRODUCT_BUNDLE_IDENTIFIER` locally when signing.
3. **Provisioning / UDID mismatch:** Certificate-based profiles only install on devices whose UDID is included in the `.mobileprovision` (unless enterprise-signed and untrusted/revoked).
4. **Device settings:** On iPhone 16 Plus, verify **Settings > Privacy & Security > Developer Mode** is enabled (when prompted/required by iOS) and the signing profile is trusted under **Settings > General > VPN & Device Management**.

---

## 4. Physical Device Verification Steps (After Successful Signing & Install)
1. Launch **FlashPort** on the iPhone 16 Plus.
2. Connect a physical USB storage drive formatted with an iOS-supported filesystem (e.g., FAT32, exFAT, APFS).
3. Tap **Select USB Drive Folder** and select a folder on the connected USB drive inside Apple's Files picker.
4. Tap **Run USB Access Test** and verify that write, readback, byte count, and SHA-256 digests report **PASS**.
5. Confirm existing files on the USB drive are untouched, and optionally use **Delete Generated Test File** to remove only `FlashPort_M0_Test_<timestamp>.bin`.

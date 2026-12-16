# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `0.1.x` | Yes |

## Security Design Summary

InkVeil is designed around **zero plaintext on disk** and **minimal in-memory / runtime exposure**:

- **At Rest**: Documents are encrypted with Argon2id + XChaCha20-Poly1305 AEAD. The default v2 container encodes ciphertext into a headerless low-entropy ASCII word stream (~4.22 bits/byte) with salt-masked metadata.
- **In Memory**: Passphrases are zeroized immediately after key derivation. Derived 256-bit `SessionKey` and rendered reading text (`LockedUtf8`) are pinned in physical RAM (`mlock` / `VirtualLock`) and wiped before release.
- **At Runtime**: Process core dumps are disabled, OS accessibility scraping (`accesskit`) is excluded at compile time, clipboard export is blocked by default, and Windows builds enable `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)`.

## Known Threat Boundaries

Please note that InkVeil cannot defend against:
1. Weak or easily guessable passphrases subjected to offline dictionary/brute-force attacks.
2. Privileged (root / Administrator / kernel-mode) memory scrapers inspecting live RAM while a document is actively unlocked.
3. Physical camera recording of the screen or plaintext `.md` copies left behind by the user before/after import.

## Reporting a Vulnerability

If you discover a cryptographic flaw, memory-wipe bypass, plaintext disk leak, or other security vulnerability:

1. **Do not** open a public GitHub Issue with exploit details.
2. Please use GitHub's private **Security Advisories** ("Report a vulnerability" under the repository's **Security** tab), or contact the maintainer directly.
3. Include affected version, OS platform, reproduction steps, and potential impact. We will acknowledge receipt promptly and coordinate a fix before public disclosure.

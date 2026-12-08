# Security

## Reporting a vulnerability

Please report vulnerabilities privately through [GitHub Security Advisories](https://github.com/polius/vault/security/advisories/new), not in a public issue. Include the steps to reproduce, the browser and VAULT version, and a sample `.vault` file if one is involved (made with a throwaway password).

You can expect a first reply within a week. Fixes are released as soon as they're ready, and reporters are credited in the GitHub release notes unless they'd rather not be.

Only the latest release is supported.

## Security model

### What VAULT does

- Files are encrypted and decrypted entirely in the browser with the Web Crypto API and Argon2id (WebAssembly). Nothing you drop on the page, and no password, leaves the device.
- The server only serves static files. The page's Content-Security-Policy allows connections to its own origin only (`connect-src 'self'`) and no third-party scripts, styles or frames, so even injected code couldn't send data elsewhere through the usual channels.
- Data is encrypted with AES-256-GCM under a key derived by Argon2id (64 MiB, 3 passes) and HKDF-SHA-256. A key commitment rejects a wrong password before anything is written. See [FORMAT.md](FORMAT.md).
- Every frame is authenticated together with the header, its position and an end-of-file flag, so edits, reordering, truncation and appended bytes are all detected.
- The original file name, size and type are encrypted. The `.vault` file's own size still reveals the approximate size of the content, and its name reveals the original name unless you choose the neutral-name option.
- Output is written straight to the chosen file (Chromium) or streamed to a browser download through a Service Worker (Firefox, Safari). Plaintext is never written to browser storage. Leftover files from VAULT 1.x, which could stage plaintext in the origin-private file system, are deleted when the page loads.
- Trusted Types are enforced, so the page can't turn strings into HTML or scripts by accident.

### Post-quantum file encryption

VAULT encrypts files with post-quantum-resistant encryption. The `.vault` format contains no asymmetric cryptography — no ECDH, ECDSA, RSA, Ed25519, X25519, or ML-KEM — so there is no public-key operation for Shor's algorithm to break.

Encryption is AES-256-GCM under an Argon2id-derived key with HKDF-SHA-256. AES-256 keeps about 128 bits of security against Grover's algorithm, and Argon2id is not broken by Shor. The password is the limiting factor: its entropy, not the cipher, decides how hard a guess is.

This claim covers the file format only. Transport security depends on the deployment; the TLS certificate signature and the Sigstore release attestation remain classical.

### What VAULT can't protect against

- **Weak passwords.** Argon2id makes each guess expensive, but a short or common password can still be guessed. VAULT estimates strength assuming a well-funded attacker (about 100,000 guesses per second) and asks for confirmation below about 50 bits. A generated 8-word passphrase gives about 103 bits.
- **A compromised device or browser.** Malware, a malicious browser extension or someone with access to your unlocked machine can read files and passwords as you use them.
- **A compromised server.** Like every web app, VAULT runs the code the server sends. Someone who controls the server (or a CDN in front of it) could serve code that leaks your data. If that's in your threat model, host VAULT yourself, pin the image by digest, verify its [build provenance](https://github.com/polius/vault/attestations), and [check what the site serves](#check-a-deployment-against-a-release) against the release.
- **Output of a failed decryption.** When decrypting a large file straight to disk, data is written before the end of the file has been verified. If verification fails later, VAULT stops and reports the file as damaged. In Chromium the partial file is never committed; in other browsers the download is marked as failed. Don't use a partial or failed download.
- **Lost passwords.** There's no recovery and no back door.

### Deployment notes

- Serve VAULT over HTTPS. Browsers disable the Web Crypto API on insecure origins (other than `localhost`), and without HTTPS the code you receive can be modified in transit.
- Keep the headers in [`nginx.conf`](nginx.conf), and turn off any feature of a CDN or proxy that rewrites pages or injects scripts (for example Cloudflare's Rocket Loader, Email Address Obfuscation or Web Analytics auto-injection): the CSP will block the injected code and parts of the page may break.
- The container runs as an unprivileged user, and also works with a read-only root filesystem (`--read-only --tmpfs /tmp`) if you want it.

### Check a deployment against a release

Every release has a `SHA256SUMS` file listing the SHA-256 of each file the site serves. To check that a VAULT deployment, yours or someone else's, serves exactly the released files (set the version and the address):

```bash
V=v2.1.4; SITE=https://vault.example.com
curl -fsSL "https://github.com/polius/vault/releases/download/$V/SHA256SUMS" -o SHA256SUMS
while read -r sum file; do [ "$(curl -fsS "$SITE/$file" | shasum -a 256 | cut -d' ' -f1)" = "$sum" ] && echo "ok        $file" || echo "DIFFERENT $file"; done < SHA256SUMS
```

Every line should say `ok`. This checks what the server sends to you, at that moment; it can't prove what it sends to someone else. Releases published before this check was added have no `SHA256SUMS`.

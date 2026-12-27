# Security policy

## Supported versions

Only the latest release line, 0.4.x, receives security fixes. Please
upgrade if you're using a version below 0.4. Older versions receive no
backports.

## Security model

### Authenticated encryption

For bytes input, `cipher="aes-ctr-hmac"` is the default. It splits the 32-byte
key into a 16-byte AES key and a 16-byte MAC key. Each message gets a fresh
12-byte nonce from `os.urandom`. The cipher encrypts with AES-128-CTR, then
computes HMAC-SHA256 over the nonce and ciphertext and truncates the result
to a 128-bit tag (Encrypt-then-MAC). The frame is
`version (1) || nonce (12) || ciphertext || tag (16)`.

Keep the number of messages per key well under 2^32. At 2^32 messages, the
probability of a repeated nonce is about 2^-33. A repeat affects only the
confidentiality of the two messages that share the nonce. Authenticity
is unaffected.

Before checking the tag, `decrypt` rejects covertexts outside the format,
impossible ranks or lengths, and incorrect version bytes. It then verifies
the tag with a constant-time comparison before decrypting anything. The
timing of these early rejections reveals only what someone can compute
without the key. Do not expose `decrypt` to untrusted callers as a timing
oracle.

### Deterministic encryption

With `cipher="ff1"` or a cipher object, encryption is deterministic and
provides no authentication or integrity protection. Equal plaintexts give
equal covertexts under the same key and tweak. Use a distinct `tweak` per
record to avoid revealing which plaintexts match. Never reuse a key across
the two ciphers.

The input domain must contain at least one million values. The output domain
must be at least as large. When encryption preserves length, these limits
apply to each nonempty length slice.

### Formats and lengths

Use trusted configuration for patterns and lengths. Never build a
`RegexFormat` from values an attacker can control. The ranking table takes
O(states x length^2) memory, and the DFA state count can grow exponentially
with the pattern.

The choice of covertext format is public. Anyone can use `rank` and `unrank`
without a key to convert covertext from one output format to another. The
key protects the plaintext and, with authenticated encryption, its integrity.
For bytes input, the frame length also reveals the plaintext length.

Both endpoints must run 0.4.x. Versions 0.3.x and earlier used a different
construction and frame layout, so they cannot read 0.4.x covertexts.

## Reporting a vulnerability

Please [open a private advisory](https://github.com/kpdyer/libfte/security/advisories/new).
You can also select *Report a vulnerability* on the repository's
[Security tab](https://github.com/kpdyer/libfte/security). Do not report
vulnerabilities in public GitHub issues, pull requests, or discussions.

Include as much detail as you can about the affected versions and platform,
the issue and its impact, and any fixes you suggest. Provide steps to
reproduce the issue or a proof of concept.

You'll receive an acknowledgement. If the issue is confirmed, a fix will
be prepared and released. The published advisory will credit you unless
you prefer to remain anonymous.

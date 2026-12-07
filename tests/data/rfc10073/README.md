# Test vector of RFC 10073

These files hold the test case `id-MLDSA65-Ed25519-SHA512` of RFC 10073, Appendix E, as
hexadecimal text. They were extracted from <https://www.rfc-editor.org/rfc/rfc10073.txt>
(SHA-256 `f3c1a1e2499eec60c54a6334281b3341307214c41938230a65dbb711dafb43c0`) by joining the wrapped lines of the JSON object and decoding
its base64 fields.

| File | Field of the RFC |
|---|---|
| `message.hex` | `m`, the message of all test cases |
| `public-key.hex` | `pk` |
| `private-key-pkcs8.hex` | `sk_pkcs8` |
| `certificate.hex` | `x5c`, a self-signed certificate of `pk` |
| `signature.hex` | `s`, over `m` with an empty context |
| `signature-with-context.hex` | `sWithContext`, over `m` with the context of the RFC |

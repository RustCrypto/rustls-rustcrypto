# RSA keys for the key-loading tests

Test keys only, generated on 2026-12-07 with OpenSSL 4.1.0. They protect nothing.

| File | Command |
|---|---|
| `rsa8192key.pkcs8.der` | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:8192 -outform DER` |
| `rsa8200key.pkcs8.der` | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:8200 -outform DER` |
| `rsa2048key.pss.pkcs8.der` | `openssl genpkey -algorithm RSA-PSS -pkeyopt rsa_keygen_bits:2048 -outform DER` |
| `rsa2048key.e3.pkcs8.der` | `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:3 -outform DER` |

The tests state what each key must do and check that aws-lc-rs does the same.

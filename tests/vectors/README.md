# Interoperability fixtures

All identities here are public test inputs. Never use them outside tests.

* v3.json contains complete signed ChaCha and AES packets for the message test. test_replay.py fixes 96-byte recipient seeds and the two 32-byte signer seeds. The test replays the nonce, encapsulation transcript and signatures. It independently derives each shared secret and verifies the full signed packet. The backend does not expose caller-selected encapsulation and signing coins.
* standards.json contains selected public cases from [NIST ACVP](https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files) internalProjection.json for FIPS 203 ML-KEM-1024 key generation and FIPS 204 ML-DSA-65 key generation and pure external signature verification. The sample includes the input file SHA-256 and case number. No claim of ACVP certification.
* The same file includes selected valid [Wycheproof](https://github.com/C2SP/wycheproof/tree/main/testvectors_v1) cases for X25519, P-256 ECDH, Ed25519, ChaCha20-Poly1305, AES-GCM and HKDF-SHA256. Source versions are 0.9rc5 and 0.9 for HKDF. The test exercises backend primitives. A P-256 primitive test does not enable suite 3.
* rfc.json contains [RFC 7748 §6.1](https://www.rfc-editor.org/rfc/rfc7748#section-6.1), [RFC 8439 §2.8.2](https://www.rfc-editor.org/rfc/rfc8439#section-2.8.2), [RFC 5869 A.1](https://www.rfc-editor.org/rfc/rfc5869#appendix-A.1), [RFC 8032 §7.1 test 1](https://www.rfc-editor.org/rfc/rfc8032#section-7.1) and [RFC 9106 §5.3](https://www.rfc-editor.org/rfc/rfc9106#section-5.3). The low-memory Argon2id example tests the backend directly. Production parameters enforce a higher floor.
* 0.1.json and 0.2.0a1.json come from the original XSIAR archive tests. They exercise the isolated reader only.

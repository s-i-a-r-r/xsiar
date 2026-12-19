# Internal functional review

M1 checked the required operation order with instrumented tests. Untrusted signatures and wrong contexts stop before decapsulation. Incorrect commitment stops before payload AEAD. Noncanonical lengths, wrong profiles, missing, duplicate or unrelated keys, modified authentication bytes and wrong contributions return the same error. The recipient order on input is immaterial. An extra byte and truncation fail. This is functional evidence only.

The suite is in P, H, fingerprints and both signatures. Padding validation follows successful AEAD. The stream reader checks the signed snapshot before decrypting. Release output must be staged until completion. The explicit unsigned API lacks origin guarantees. It is excluded from CLI and record use.

Outstanding work includes external cryptographic review, timing analysis, side channels, hardware behavior and a second implementation comparison. Python does not guarantee constant time or erasure. No independent assurance is implied.

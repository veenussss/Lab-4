**Venus: Why did you split the program into several modules instead of putting everything in one file?**

**Codex:** Each module handles a separate responsibility. `protocol.py` communicates with the server, `cert.py` verifies certificates, `aeskey.py` generates AES keys, and `elgamal.py` handles El Gamal arithmetic and serialization. `client.py` coordinates those steps. This makes failures easier to investigate: a certificate-signature problem can be checked separately from a socket problem. It also made adding the graphical interface easier because `gui.py` calls the same `client.run_workflow` function as the command-line interface. The verification and encryption logic did not need to be copied into the interface.

**Venus: If the certificate has a valid CA signature, why do we also check its username, parameters, and public-key range?**

**Codex:** A valid signature establishes that the CA signed those certificate bytes. It does not establish that the certificate belongs to the recipient you requested. Someone could substitute another user's valid certificate. `verify_certificate` therefore checks the requested username after checking the signature, then checks that `p` and `alpha` match the trusted local configuration and that `beta` is between `1` and `p - 1`. It returns a `VerifiedCertificate` only after all five checks pass. The tests include certificates signed by a synthetic CA with incorrect usernames, parameters, or key ranges, so they test these checks independently of signature failure.

**Venus: Why preserve the certificate's exact bytes and CRLF line endings? Wouldn't reading it as ordinary text be simpler?**

**Codex:** Signature verification depends on the exact signed bytes, including line endings. A text reader may translate CRLF into LF, changing the message even though it looks identical on screen. The client saves the downloaded bytes directly. In `cert.py`, it separates lines using `b"\r\n"` and constructs the signed message from the original first five byte lines, restoring their CRLF separators. The divider and its CRLF are included; the signature line is excluded. Rebuilding the message from parsed integers or trimming whitespace could change what the CA signed.

**Venus: Why run graphical-interface operations in a background thread?**

**Codex:** Server requests can take time or reach the socket timeout. The browser interface starts the workflow in a worker thread and collects progress events, while the browser polls for those events. This lets the interface continue updating while the request runs. Expected failures use `ClientError` messages, and unexpected exceptions produce a generic message rather than exposing arbitrary exception details that might contain sensitive data. The interface displays progress and results, never the AES key or private exponent.

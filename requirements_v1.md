## 1. Objective and Scope

Build a command-line Python client that:

1. Fetches a certificate for a chosen username from the crypto server over TCP and verifies the CA's RSA signature on it, which establishes that the public key inside is trustworthy.
2. Generates a random 256-bit AES key and writes its base64 form to a file.
3. El Gamal-encrypts the base64 text of that AES key with the recipient's public key (from the verified certificate) and writes the result to a file.

Only the holder of the recipient's El Gamal private exponent can recover the AES key.

Read `crypto_message_spec_v3.md` from the working folder for command `get_certificate`. The AES key is generated locally.

## 2. Configuration, Inputs, Outputs, Environment

The client is written in Python 3 and uses the `cryptography` library for RSA-PSS verification, plus the standard `socket`, `struct`, `json`, `base64` and `secrets` modules. RSA must not be implemented by hand.

**Server (constants at the top of the file)**:
- Host: `18.225.10.8`
- Port: `8080` (plain TCP; not HTTP, not TLS)
- Socket timeout: 30 seconds

**Two different usernames are involved**:
- **Default username**: (`username` in the request header). The server only accepts requests from recognised users. Take it from an environment variable `CRYPTO_USERNAME` (the value is `vkanobay`), falling back to a prompt if the variable is not set. Never hard-code it in the source, and keep it out of shared logs and shared repos.
- **The recipient's username**: (`cert_username` in the request header): the user whose certificate is sought after. There should be a prompt for it.

**Input file: `Pre_installed_CA_information.txt`** It contains explanatory text followed by three items:
- `p = 4294967291` - the El Gamal prime, shared by everyone (the largest prime below 2^32).
- `alpha = 1000005` - the El Gamal base alpha (the primitive element), shared by everyone.
- `CA public RSA key =` followed by a PEM block (`-----BEGIN PUBLIC KEY-----` … `-----END PUBLIC KEY-----`), a 2048-bit RSA public key.

The client must read p and alpha from this file (not hard-code them) and load the CA key from the PEM block.

**Local key files (for self-testing)**
- `my_public_key.txt` contains the El Gamal public key associated with the default username, `beta = alpha^a mod p`.
  - It may be compared with the public key in the default username's verified certificate.
  - It must not replace fetching and verifying a certificate.
- `my_private_key.txt` contains the private exponent, `a`, associated with the default username.
  - Use it only for local decryption tests when encrypting to the default username.
  - Never print, log, or include its value in source code or documentation.
  - Exclude this file from version control using `.gitignore`.
- Neither file is required when encrypting an AES key for another recipient.
- The main encryption workflow always uses the public key from the recipient's verified certificate.

**Outputs** (names are constants, defaults below):
- `aes_key.txt` - the base64 AES key (one line, 44 characters).
- `elgamal_encrypted.txt` - the El Gamal ciphertext (11 lines, see section 6).
- `<cert_username>_certificate.txt` - the downloaded certificate saved exactly as received, byte for byte. Save it **before** verification so a failing certificate can be inspected, but never use anything from it until it verifies.

**Layout**: `client.py` (CLI), `protocol.py` (framing and `get_certificate`), `cert.py` (parse and verify), `elgamal.py` (math), `aeskey.py`, `tests/`.

## 3. Server Protocol (`get_certificate`)

Follow sections 2-4 and 7 of the `cryto_message_spec_v3.md` file in the folder.

## 4. Functional Requirements

### FR1 - Load the CA information
- Read `Pre_installed_CA_information.txt`.
- Extract `p` and `alpha` as integers (for example with the multiline regexes `^p\s*=\s*(\d+)` and `^alpha\s*=\s*(\d+)`).
- Extract the text from `-----BEGIN PUBLIC KEY-----` through `-----END PUBLIC KEY-----` and load it with `load_pem_public_key`. Ignore the explanatory text before it.
- Fail clearly if any of the three items is missing.

### FR2 - Fetch the certificate
- Prompt for the recipient's username, get the default username, and perform the `get_certificate` exchange.
- Keep the certificate as raw bytes. Do not decode and re-encode it, and do not normalise newlines.

### FR3 - Verify the certificate (critical; all steps, in this order)

**Certificate format**: 
- The file is exactly six lines.
- Every line, including the last, ends with CRLF (`\r\n`). 
- ASCII only, no blank lines:
```
prime number basis = <p>
primitive element = <alpha>
username = <username>
user public key = <integer>
----------------------------------------
<signature: standard base64 on one line>
```

**Verification steps**:
1. **Format check**: The bytes decode as ASCII, end with `\r\n`, and `split("\r\n")` gives exactly 7 items (6 lines plus a final empty string). Line 5 is exactly 40 hyphens. Lines 1-4 match the labels `prime number basis = `, `primitive element = `, `username = `, `user public key = `, with integer values for p, alpha and the public key.
2. **Signature check**:
   - Signed data: the bytes of lines 1 to 5, each followed by CRLF. The hyphen line and its CRLF are included, and the signature line is not.
   - Signature: line 6, decoded with standard base64 (`validate=True`). It is a 256-byte RSA-2048 signature (344 base64 characters).
   - Verify with the CA key from FR1: RSA-PSS, MGF1 with SHA-256, salt length 32, hash SHA-256.
   - On `InvalidSignature`, reject the certificate. Nothing in it may be used.
3. **Username check**: The `username` line equals the username that was requested (case-sensitive). This stops a wrong certificate being substituted.
4. **Parameter check**: `p` and `alpha` in the certificate equal the values from `Pre_installed_CA_information.txt`.
5. **Public key range**: The user public key is an integer with `1 ≤ key ≤ p - 1`.

If any step fails, print which check failed, abort, and do not continue to encryption. Only after all five pass is the public key used.

### FR4 - Extract the recipient's El Gamal public key
- The `user public key` value of the verified certificate is : **beta = alpha^a mod p**.
- `p` and `alpha` are the shared values from FR1.

### FR5 - Generate the AES key
- 32 random bytes from `secrets.token_bytes(32)`.
- Base64-encode them (standard alphabet, with padding). The result is exactly **44 characters**, e.g. `/Fz7K1XbuZk2URrptscyGy8SPS+xPMTbdRLhNSH8GMU=`.
- Write that string to the AES key file. The El Gamal step uses only the 44 characters, never a trailing newline.

### FR6 - El Gamal encrypt the base64 text (see section 5 and 7)
- The plaintext is the **44-character base64 string** (as ASCII bytes), **not** the raw 32 key bytes.
- Write the output file as specified in section 7.

### FR7 - CLI behaviour
- Prompt for the recipient's username (optionally also accept it as a command-line argument).
- Print concise progress: certificate fetched; each verification check passed or failed; files written.
- Show "no certificate for that user" as a normal message, and server or network errors as clear failures.

## 5. El Gamal Cryptographic Operation

El Gamal, a Diffie-Hellman key agreement, will be used to mask a message.

**Public values**: the prime `p = 4294967291`, the base `alpha = 1000005`, and `beta = alpha^a mod p`. The private key is the exponent `a`. Recovering `a` from `beta` is the discrete-logarithm problem, which is hard.

**Encrypting a message `x`**:
1. Choose a fresh random `b in {1, …, p-1}` for every chunk. `b` is effectively a nonce, so the same plaintext encrypts differently each time.
2. `sigma = alpha^b mod p` (this is `y1`)
3. `delta = beta^b mod p` (the shared secret)
4. `y2 = (delta · x) mod p`
5. Send `(sigma, y2)`.

**Decrypting `x`**:
1. `delta = sigma^a mod p`
2. `delta^{-1}` via the Extended Euclidean Algorithm. In Python, `pow(delta, -1, p)` is equivalent. The inverse exists because `gcd(delta, p) = 1`.
3. `x = (delta^{-1} · y2) mod p`

Use Python's three-argument `pow(base, exp, mod)` for all modular exponentiation. 

### What follows from `p = 4294967291`
- `p < 2^32`, so `sigma` and `y2` (both reduced mod p) always fit in 4 bytes.
- The base64 text is ASCII, so every byte is at most `0x7A` and every 4-byte chunk satisfies `x \le 0x7A7A7A7A < p`. The requirement `x < p` therefore always holds. Keep it as an assertion anyway.
- A chunk is never `0`, because base64 characters are never the null byte.
- Assert `1 \le b \le p-1`.

## 6. Chunking and Serialization (exact)

1. `m = base64_text.encode("ascii")` - 44 bytes.
2. Split `m` into 11 groups of 4 bytes, in order.
3. For each group, `x = int.from_bytes(group, "big")` - a 32-bit unsigned integer.
4. Encrypt `x` to `(sigma, y2)` with a fresh `b`.
5. Serialize as `sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")` - 8 bytes, sigma first, both big-endian.
6. `base64.b64encode(8_bytes)` gives 12 characters (11 characters plus one `=` of padding).

## 7. Output File Formats

**AES key file**: one base64 line of 44 characters.

**El Gamal file**:
- Exactly 11 lines, one per group, in order.
- Each line is the 12-character base64 of `sigma||y2`.
- Every line ends with CRLF (`\r\n`), with no other content (no header, no blank line).
- Write in binary mode (`open(path, "wb")`) so Python does not translate `\r\n`.

## 8. Non-functional and Security Requirements

- Use `secrets` or `os.urandom`, never `random`, for the AES key and every `b`.
- Never log or print the AES key, any `b` value, or your own username beyond what the user asked to see.
- Never skip or weaken certificate verification. No `try/except: pass` and no "continue anyway".
- Never use a public key from a certificate that failed any check in FR3.
- No hard-coded secrets. Keep the server host, port and file names in clearly named constants.
- Comment the code to map steps to the lecture's variables (`p, alpha, beta, b, sigma, delta, y1, y2`).
- Implement the El Gamal math in a small module using `pow()`. Do not pull in third-party El Gamal implementations.
- Do network calls with a timeout so the client never hangs.

## 9. Testing and Acceptance Criteria

### Local round-trip test using the default username's certificate

1. Obtain the default username from `CRYPTO_USERNAME`, falling back to a prompt if the environment variable is not set.
2. Fetch the certificate for the default username:
   - Set both `username` and `cert_username` in the request to the default username.
   - Perform all verification checks in FR3.
3. Confirm that the public key in the verified certificate matches `my_public_key.txt`.
4. Read the private exponent, `a`, from `my_private_key.txt`, and confirm:
   - `pow(alpha, a, p)` equals the public key in the verified certificate.
5. Generate a random 256-bit AES key and encode it as 44 base64 characters.
6. Encrypt that text using the public key from the verified certificate and the chunking rules in section 6.
7. Confirm that the ciphertext file contains exactly 11 lines:
   - Each line contains 12 base64 characters followed by CRLF.
   - The complete file is exactly 154 bytes.
8. Read the ciphertext file. For each line:
   - Remove its CRLF terminator and base64-decode it into exactly 8 bytes.
   - Interpret the first 4 bytes as `sigma` and the last 4 bytes as `y2`, both unsigned and big-endian.
   - Compute `delta = pow(sigma, a, p)`.
   - Compute `x = (pow(delta, -1, p) * y2) % p`.
   - Convert `x` back into exactly 4 bytes using `x.to_bytes(4, "big")`.
9. Concatenate the recovered chunks in order.
10. Confirm that the recovered bytes exactly match the original 44-character base64 text encoded as ASCII.
11. Confirm that base64-decoding the recovered text produces the original 32-byte AES key.

Report only whether the test passed or failed; do not display secret values.

Decryption is a local testing helper, not a required user-facing feature of the main client.

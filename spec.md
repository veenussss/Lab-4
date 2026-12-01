# Software Specification: El Gamal and Certificates

## 1. Purpose and Source Requirements

Implement a Python command-line client that obtains a recipient's certificate from the course crypto server, verifies it using the preinstalled CA public key, generates a random 256-bit AES key locally, and encrypts the key's base64 text using the recipient's El Gamal public key.

This specification consolidates `requirements_v1.md` and the additions in `requirements_v2.md`. The v2 clarifications apply where v1 leaves a detail unspecified. Wire compatibility and certificate format follow `crypto_message_spec_v3.md`, sections 2-4, 8, and 13. The misspelled protocol filename in v1 refers to that file.

The design choices made here include Python 3.11 or later as the implementation target, an optional `--recipient` argument, an explicit `--self-test` mode, the module interfaces below, and exclusive creation of encryption output files. The document specifies the software to build; it does not claim that the implementation or tests already exist.

## 2. Scope and Trust Model

### 2.1 Supported operations

1. Load trusted El Gamal parameters and the CA RSA public key from a local file.
2. Obtain and validate the default username and recipient's username.
3. Request the recipient's certificate over plain TCP.
4. Save its exact bytes, then perform all five certificate verification checks.
5. Generate one AES key and encrypt its base64 representation in eleven four-byte chunks.
6. Save the plaintext base64 key and the serialized El Gamal ciphertext.
7. On explicit request, run a self-test using the default username's certificate and local key files.

Only the `get_certificate` server command is used. Document encryption with AES, HMAC generation, certificate issuance, key generation on the server, remote decryption, and uploading ciphertext are outside scope. There is no general-purpose decryption CLI; decryption exists only as a testing helper.

### 2.2 Roles and cryptographic values

| Name | Meaning |
|---|---|
| Default username | Recognized server user making the request; always sent in the request's `username` field. |
| Recipient's username | User whose certificate is requested; sent in `cert_username`. |
| `p`, `alpha` | Shared El Gamal parameters loaded from the trusted local CA information file. |
| `a` | Recipient's private El Gamal exponent. It belongs to the default username only when that username is the recipient. |
| `beta` | Recipient's public key: `pow(alpha, a, p)`. Obtain it from the verified certificate. |
| `b` | Fresh secret sender exponent for one chunk; not the sender's long-term private key. |
| `sigma`, `y1` | Public value `pow(alpha, b, p)` accompanying an encrypted chunk. |
| `delta` | Shared secret mask for one chunk; separate from the generated AES key. |
| `x` | Unsigned big-endian integer made from four ASCII characters of the AES key's base64 text. |
| `y2` | Masked message: `(delta * x) % p`. |

The CA public key is the local trust anchor. The network and downloaded certificate are untrusted until verification succeeds. The server distributes certificates; the client verifies them. RSA-PSS authenticates the certificate, El Gamal encrypts the key text, and base64 makes bytes printable without providing confidentiality.

These are teaching parameters. The lab's 32-bit prime does not provide production-strength protection for a 256-bit key. Preserve the supplied parameters and protocol for course interoperability.

## 3. Runtime, Configuration, and Project Layout

### 3.1 Runtime and dependencies

- Implementation target: Python 3.11 or later.
- Third-party runtime dependency: `cryptography`, listed in `requirements.txt`.
- Use standard-library modules for sockets, framing, JSON, base64, randomness, paths, CLI parsing, and tests. Use `unittest` for the offline suite.
- Use the library's RSA-PSS verification; do not implement RSA by hand.
- Implement El Gamal using Python integer arithmetic and three-argument `pow`; do not use a third-party El Gamal package.
- Importing modules must not prompt, connect to the server, or create files.

### 3.2 Constants and path resolution

Define application constants near the top of `client.py`; pass configuration into lower-level functions instead of having them import the CLI.

| Constant | Value |
|---|---|
| `SERVER_HOST` | `18.225.10.8` |
| `SERVER_PORT` | `8080` |
| `SOCKET_TIMEOUT_SECONDS` | `30` |
| `MAX_HEADER_BYTES` | `1000` |
| `MAX_PAYLOAD_BYTES` | `1048576` |
| `CA_INFO_FILENAME` | `Pre_installed_CA_information.txt` |
| `AES_KEY_FILENAME` | `aes_key.txt` |
| `CIPHERTEXT_FILENAME` | `elgamal_encrypted.txt` |
| `PUBLIC_KEY_FILENAME` | `my_public_key.txt` |
| `PRIVATE_KEY_FILENAME` | `my_private_key.txt` |

Default input and output paths are relative to `Path(__file__).resolve().parent` in `client.py`, not the shell's working directory. Certificate filenames are `<recipient_username>_certificate.txt`, constructed only after recipient validation. Do not hard-code the actual default username or any private key in source code.

### 3.3 Deliverables and responsibilities

| File or directory | Responsibility |
|---|---|
| `client.py` | Argument parsing, prompts, validation of usernames, configuration, workflow coordination, file writes, self-test, and exit statuses. |
| `protocol.py` | Exact TCP framing, bounded reply parsing, and `get_certificate`. No prompts or file writes. |
| `cert.py` | CA information loading, certificate parsing, five verification checks, and verified certificate data. |
| `aeskey.py` | Generate 32 random key bytes and their standard-base64 text. |
| `elgamal.py` | Chunk arithmetic, eleven-chunk encryption/serialization, and local decryption helper. No networking or file writes. |
| `errors.py` | Shared application exception type with safe error categories and messages. |
| `tests/` | Offline tests, synthetic keys/certificates, and controlled socket/randomness fixtures. |
| `requirements.txt` | Third-party dependency `cryptography`. |
| `README.md` | Setup, execution, output interpretation, offline testing, and explicit self-test instructions. |
| `.gitignore` | Exclude private keys, plaintext AES-key outputs, temporary plaintext-key files, and local configuration containing the default username. |

## 4. Data Structures and Module Interfaces

Use immutable records for trusted data. The following names and signatures define the implementation boundaries; type annotations are illustrative Python notation.

```python
CAInfo(p: int, alpha: int, rsa_public_key: RSAPublicKey)
VerifiedCertificate(username: str, p: int, alpha: int, beta: int)
```

Only the certificate verifier constructs `VerifiedCertificate` during normal execution. Parsed but unverified fields remain internal to `cert.py` and must not be passed to encryption. Secret data must not appear in object representations used for diagnostics.

| Module | Interface | Contract |
|---|---|---|
| `client` | `main(argv: list[str] \| None = None) -> int` | Run the selected mode and return a documented exit status. |
| `protocol` | `recv_exact(sock, n: int) -> bytes` | Read exactly `n` bytes or fail; zero returns immediately; negative lengths are invalid. |
| `protocol` | `get_certificate(host, port, default_username, recipient_username, timeout, max_header_bytes, max_payload_bytes) -> bytes \| None` | Return raw certificate bytes, return `None` for the specific missing-certificate response, or raise an application error. |
| `cert` | `load_ca_info(path: Path) -> CAInfo` | Read and validate the trusted local configuration. |
| `cert` | `verify_certificate(raw: bytes, requested_username: str, ca: CAInfo) -> VerifiedCertificate` | Perform all five ordered checks; return trusted fields only if all pass. |
| `aeskey` | `generate_aes_key() -> tuple[bytes, str]` | Return the same key as 32 raw bytes and 44 ASCII base64 characters. |
| `elgamal` | `encrypt_chunk(x, p, alpha, beta) -> tuple[int, int]` | Generate one fresh secure exponent and return `(sigma, y2)`. |
| `elgamal` | `encrypt_key_text(text: str, recipient: VerifiedCertificate) -> bytes` | Validate the key text, encrypt eleven chunks, and return the complete 154-byte ciphertext file content. |
| `elgamal` | `decrypt_key_text(blob: bytes, p: int, a: int) -> str` | Testing helper: strictly parse the ciphertext, decrypt all chunks, and return validated 44-character key text. |

Production encryption always draws randomness from `secrets`. Tests may patch the random source to known values within a scoped test; the CLI must not expose a seed or fixed-exponent option.

## 5. CLI and Input Contracts

### 5.1 Commands

```text
python client.py
python client.py --recipient <recipient_username>
python client.py --self-test
python -m unittest discover -s tests -v
```

`--recipient` and `--self-test` are mutually exclusive. `--help` describes usage and exits without requiring configuration or networking.

Normal mode prompts for the recipient if `--recipient` is absent. Obtain the default username from `CRYPTO_USERNAME`; if unset or empty after trimming surrounding whitespace, prompt for it. Trim surrounding whitespace from usernames supplied by the environment, arguments, or prompts. Preserve case and reject invalid values without silently removing internal characters.

Validate with full matches:

- Default username: `[A-Za-z0-9_.-]{1,32}`.
- Recipient's username: `[A-Za-z0-9_-]{1,32}`.

In self-test mode, use the default username for both request fields and require it to pass the stricter recipient validation too. Do not prompt for another recipient in that mode. On invalid input, report a validation error and exit; the user may rerun with corrected input.

### 5.2 CA information file

Read the explanatory text plus exactly one `p` entry, one `alpha` entry, and one complete `BEGIN PUBLIC KEY` / `END PUBLIC KEY` PEM block. Ignore explanatory prose. Reject missing, malformed, or duplicate entries.

- Integer entries use unsigned ASCII decimal digits. Allow horizontal whitespace around `=` and trailing horizontal whitespace.
- Require `2 < p < 2**32` and `1 < alpha < p`.
- Load the PEM block using `serialization.load_pem_public_key`.
- Require an RSA public key with a 2048-bit modulus.
- Read `p` and `alpha` from this file. The supplied values are `4294967291` and `1000005`; those numbers document the course configuration rather than replacing file loading.
- Range validation is not a primality or generator-order proof. The locally installed course parameters are trusted.

### 5.3 Self-test key files

Each file contains one unsigned decimal integer with optional surrounding ASCII whitespace. Labels, JSON, and PEM are invalid. Require `1 <= a <= p - 1` and `1 <= beta <= p - 1`.

Only self-test mode reads these files. The local public key must equal the verified certificate's `beta`, and `pow(alpha, a, p)` must equal that same value. Missing or malformed local keys do not affect normal encryption for another recipient.

## 6. TCP Protocol

### 6.1 Request framing

Use plain TCP with one connection per request and a 30-second socket timeout for connection and subsequent socket operations. Always close the connection, including on exceptions. Do not use HTTP, TLS, or WebSockets.

Construct this header with the validated usernames:

```json
{"type":"get_certificate","username":"<default_username>","cert_username":"<recipient_username>","payload_len":0}
```

Encode it as UTF-8, require a header size of at most 1000 bytes, and send:

```text
4-byte unsigned big-endian header length | UTF-8 JSON header
```

Use `struct.pack(">I", len(header_bytes))` and `sendall`. There is no payload or ready/acknowledgement exchange. Count encoded bytes, not characters.

### 6.2 Response framing and validation

1. Read exactly four prefix bytes with `recv_exact` and decode their unsigned big-endian length.
2. Require a header length in `1..1000` before reading the header.
3. Read that many bytes, decode UTF-8, and parse a JSON object. Reject invalid encoding, malformed JSON, and non-object JSON.
4. Read `payload_len`, defaulting to zero if omitted. Require an integer that is not a boolean, in `0..1048576`. Validate before reading payload bytes.
5. Read exactly the declared payload length.
6. Interpret the response using the following table.

| Response | Required fields and payload | Result |
|---|---|---|
| `certificate_result` | Nonempty payload | Return the certificate bytes unchanged. |
| `error` with `detail == "no certificate for that user"` | String detail, no payload | Return `None`. |
| Other `error` | String detail, no payload | Raise a server error with a safe generic message. |
| Missing/unexpected type or inconsistent fields | Any | Raise a protocol error. |

`recv_exact` loops across partial reads. If `recv` returns empty before the requested number of bytes arrives, report a truncated response. A zero-byte request returns `b""` without reading. Connection refusal, reset, timeout, and truncation stop the workflow. Do not assume every certificate has the sample's 501-byte length.

## 7. Certificate Storage and Verification

Save the downloaded payload using binary mode to `<recipient_username>_certificate.txt` before verification. Saving failure aborts the operation. A later download may replace the certificate file for the same recipient, even if the new certificate fails verification. It is an inspection artifact, not a trusted cache.

The certificate consists of exactly these six ASCII lines; every line, including line 6, ends in CRLF:

```text
prime number basis = <p>
primitive element = <alpha>
username = <recipient_username>
user public key = <beta>
----------------------------------------
<standard-base64 RSA signature>
```

Perform the following checks in order. Parsing fields for validation is allowed before signature verification; encryption using those fields is not.

### Check 1: Format

- Split raw bytes on `b"\r\n"`; require six nonempty lines plus one final empty item.
- Reject non-ASCII bytes, a byte-order mark, lone CR/LF characters, extra lines, and a missing final CRLF.
- Match the first four labels exactly, with no trimming or normalization of signed fields.
- Require unsigned ASCII decimal integers for `p`, `alpha`, and `beta`; require recipient username syntax for the username.
- Require line 5 to be exactly 40 hyphens.

### Check 2: Signature

- Require line 6 to contain 344 standard-base64 characters; decode with `base64.b64decode(..., validate=True)` and require 256 signature bytes.
- The signed data is the original bytes of lines 1-5, each including its CRLF. Do not rebuild it from parsed values or include line 6.
- Verify with the CA's RSA key using RSA-PSS, SHA-256, MGF1 with SHA-256, and exactly 32 salt bytes. Do not use automatic or maximum salt length.
- Invalid base64, wrong signature length, and `InvalidSignature` fail this check.

### Checks 3-5: Binding and range

3. Require the signed username to equal the requested recipient's username, case-sensitively.
4. Require signed `p` and `alpha` to match the locally loaded parameters.
5. Require `1 <= beta <= p - 1`.

Only after all checks pass, construct `VerifiedCertificate`. A failure reports its check category and stops; there is no bypass. Normal-mode progress reports each check as passed or identifies the first failure. Self-test mode suppresses routine progress and reports its final result with a safe failure category if needed.

## 8. AES Key Generation and El Gamal Encoding

### 8.1 AES key text

After certificate verification and output-conflict checks succeed:

```python
raw_key = secrets.token_bytes(32)
key_text = base64.b64encode(raw_key).decode("ascii")
```

The text must contain exactly 44 characters and decode to the same 32-byte key. This text, not the raw bytes, is the El Gamal plaintext. The key file and ciphertext must come from this single generation operation.

### 8.2 Per-chunk operation

Encode `key_text` as ASCII bytes and divide it into eleven consecutive four-byte groups. For each group:

```python
x = int.from_bytes(group, "big")
b = secrets.randbelow(p - 1) + 1
sigma = pow(alpha, b, p)
delta = pow(beta, b, p)
y2 = (delta * x) % p
pair_bytes = sigma.to_bytes(4, "big") + y2.to_bytes(4, "big")
line = base64.b64encode(pair_bytes) + b"\r\n"
```

Enforce `0 < x < p`, `1 <= beta <= p - 1`, and `1 <= b <= p - 1` with runtime checks; assertions may supplement but not replace them. Base64 ASCII chunks fit below the supplied prime. The values reduced modulo `p` fit in four bytes because `p < 2**32`.

Make a separate secure random draw for each chunk and each run. Do not reuse a single `b` deliberately. Independent draws may coincide, so uniqueness is not an acceptance condition. Never write or log `b` or `delta`.

Validate `encrypt_key_text` input as exactly 44 ASCII characters of canonical standard base64 encoding 32 bytes. Join the eleven encoded lines in their original order. In Python code, `^` means XOR; use `pow` for the modular exponentiation shown above.

## 9. Output Formats and File Lifecycle

| File | Content | Size and terminators |
|---|---|---|
| `aes_key.txt` | Standard-base64 text of the generated AES key | Exactly 44 ASCII bytes; no BOM or trailing newline. |
| `elgamal_encrypted.txt` | Base64 of each eight-byte pair, `sigma` followed by `y2` | Eleven 12-character lines, each followed by CRLF; exactly 154 bytes. |
| `<recipient_username>_certificate.txt` | Downloaded certificate | Exact received bytes, including all CRLF terminators; length varies. |

Use binary writes for all three files. The ciphertext has no headers, blank lines, or extra newline after its last CRLF. Each ciphertext line ends in one `=` before CRLF.

Before generating a key, check both encryption output paths. If either exists, report a conflict and leave both unchanged. The user can move existing files before rerunning; there is no overwrite option in this design.

Build both encryption outputs in memory from one generated key. After verification, create both destinations exclusively (`xb`) before writing either, so a file appearing after the initial check is not overwritten. Track ownership of files created during this attempt. If exclusive creation or writing fails, close handles and attempt to remove only those newly created files. Never delete or truncate a pre-existing file. If cleanup fails, report the affected output role as incomplete. Success is reported only after both writes and closes succeed.

This prevents silent overwrite and handles ordinary write failures; it does not promise a filesystem transaction across two files or crash recovery. A sudden process or machine failure can leave partial outputs, which must not be treated as a completed run.

## 10. Workflows

### 10.1 Normal encryption

```text
Parse CLI and obtain usernames
    -> validate usernames and load trusted CA information
    -> request certificate
    -> save raw certificate
    -> verify format, signature, username, parameters, and key range
    -> check both encryption output paths
    -> generate one AES key
    -> encrypt eleven chunks
    -> write both outputs
    -> report success
```

A missing certificate ends normally with its specific message and no new key or ciphertext. Any other failure ends with a nonzero status. No AES key is generated and neither encryption output is modified if certificate acquisition, saving, or verification fails.

### 10.2 Explicit live self-test

1. Validate the default username as both a requester and recipient. Load CA information.
2. Fetch, save, and verify the certificate using the default username for both request fields.
3. Read the local public/private key files; verify their ranges and consistency with the certificate.
4. Apply the same output-conflict policy as normal mode.
5. Generate one AES key, encrypt its text, and write the normal output files.
6. Read both output files from disk and verify their exact sizes and formats.
7. Decrypt the ciphertext with the local private exponent using the helper described below.
8. Compare the recovered text with the original text and the stored AES-key text. Strictly base64-decode it and compare with the original 32 raw key bytes.
9. Report `Self-test passed.` only if every check succeeds. Otherwise report `Self-test failed: <safe category>.` and return nonzero.

The self-test leaves successful output files available for inspection and follows the same conflict policy on reruns. It runs only when explicitly requested. A missing certificate is a failed self-test because the round trip cannot complete; normal mode still treats that server response as a normal outcome.

### 10.3 Local decryption helper

Require exactly eleven CRLF-terminated lines and 154 total bytes. Each line must be canonical standard base64 of exactly eight bytes. Decode the first four bytes as `sigma` and the last four as `y2`, both unsigned and big-endian. Require `1 <= sigma < p` and `0 <= y2 < p` before arithmetic.

For each pair:

```python
delta = pow(sigma, a, p)
x = (pow(delta, -1, p) * y2) % p
group = x.to_bytes(4, "big")
```

Reject a nonexistent modular inverse or invalid result. Concatenate all eleven groups in order, decode ASCII, and require canonical 44-character standard base64 encoding exactly 32 bytes. The helper must not print or persist recovered secret data itself. Successful parsing alone does not authenticate El Gamal ciphertext; the self-test additionally compares the recovered key with its known original.

## 11. Errors, Progress, and Secret Handling

Use an application exception such as `ClientError(category, message)` with a sanitized message. Categories include `input`, `configuration`, `network`, `protocol`, `server`, `certificate_format`, `certificate_signature`, `certificate_username`, `certificate_parameters`, `certificate_key`, `output_conflict`, `file_io`, and `self_test`.

The CLI catches expected application errors at its outer boundary. Library exceptions are translated at the responsible module boundary without including raw certificate, request, or key contents. Do not suppress failures with `except: pass` or continue encryption after an error.

| Outcome | Exit status | User-visible result |
|---|---|---|
| Normal encryption succeeded | `0` | Certificate fetched/verified and both outputs written. |
| No certificate in normal mode | `0` | `no certificate for that user` |
| Self-test passed | `0` | `Self-test passed.` |
| Operational or self-test failure | `1` | Safe category and concise explanation. |
| Invalid CLI syntax | `2` | Argument parser usage error. |
| User cancellation during execution | `130` | Brief cancellation message; close resources. |

Use stdout for normal progress/results and stderr for failures. Do not echo the default username, raw headers, private exponent, AES key, `b`, or `delta` in application output. Normal mode may identify non-secret output roles and the fixed AES/ciphertext filenames. Self-test mode prints only its result and an optional safe failure category.

Exclude real private keys, plaintext AES-key outputs, temporary plaintext-key files, and local username configuration from shared repositories and fixtures. Use synthetic secrets in offline tests. Do not automatically read a `.env` file; the environment variable is sufficient. Missing local self-test keys must not affect normal mode.

## 12. Verification and Acceptance Plan

### 12.1 Offline tests

Offline tests run without network access, a configured default username, or the user's real key files. Use temporary directories, controlled socket responses or a loopback fake server, and synthetic test RSA/El Gamal keys. Production trust anchors must not be replaced through a CLI test option.

| ID | Behaviour under test | Required result |
|---|---|---|
| T01 | CA information parsing | Accept the provided format; reject missing/duplicate entries, invalid integers, malformed PEM, non-RSA keys, and wrong RSA size. |
| T02 | Username handling | Preserve case; apply distinct requester/recipient character rules; test empty environment fallback and self-test validation. |
| T03 | Request encoding | Correct JSON fields, zero payload, byte-counted UTF-8 header length, and four-byte big-endian prefix. |
| T04 | Fragmented response | Reconstruct prefix, header, and payload delivered in small fragments; handle `recv_exact(sock, 0)` without reading. |
| T05 | Network and framing errors | Reject truncated stages, timeout/reset, invalid UTF-8/JSON, non-object headers, invalid lengths including booleans, oversized messages, and unexpected response types. |
| T06 | Server outcomes | Distinguish a missing certificate from generic server failure; generate no AES key in either case. |
| T07 | Course sample certificate | Reconstruct protocol section 13.5 with CRLF after every line; verify against the supplied CA key for requested username `mperkin2`. |
| T08 | Certificate format/signature failures | Reject changed signed bytes, changed signature bytes, bad base64/length, incorrect labels/divider, LF-only endings, stray CR/LF, extra lines, BOM, and missing final CRLF. |
| T09 | Post-signature checks | With a synthetic CA, correctly sign wrong-username, wrong-parameter, and out-of-range-key certificates; reject at the appropriate later check. |
| T10 | AES generation | Produce 32 bytes and their matching 44-character standard-base64 representation; use the same key for both outputs. |
| T11 | Arithmetic vector | For `p=23`, `alpha=5`, `a=6`, `b=3`, `x=7`, expect `beta=8`, `sigma=10`, `delta=6`, `y2=19`, and recovered `x=7`. Test arithmetic separately from four-byte key chunking. |
| T12 | Random draw usage | Confirm eleven separate exponent draws with a scoped controlled source; do not require random outputs to be unique. |
| T13 | End-to-end offline round trip | With course parameters and synthetic recipient keys, serialize, reread, decrypt, and recover the exact original text and raw AES key. |
| T14 | Output encoding | Assert 44 and 154 byte sizes, exact CRLF placement, eleven eight-byte decoded pairs, and big-endian `sigma` before `y2`. |
| T15 | File failures and conflicts | Verification failure leaves encryption outputs untouched; either existing output prevents overwrites; simulated create/write/close failures never report success and preserve pre-existing files. |
| T16 | Local self-test keys | Reject missing, malformed, out-of-range, or inconsistent local keys in self-test; normal mode works without them. |
| T17 | CLI and diagnostics | Validate exit statuses, argument exclusivity, no import-time side effects, script-relative paths, and absence of synthetic secret values in captured output. |
| T18 | Decryption input validation | Reject malformed line counts/base64, wrong pair widths, invalid component ranges, and recovered data that is not valid 32-byte key text. |

### 12.2 Live acceptance

After offline tests pass, explicitly run normal mode against a known recipient and the live self-test against the default username when its certificate is available. Verify that the saved certificate is the received payload and that both encryption output formats match section 9. The live self-test must recover the original key exactly.

If server access or the default username's certificate is unavailable, record live acceptance as not completed. Do not treat a skipped live test as a passing test or weaken verification to complete it.

### 12.3 Requirements traceability

| Source requirement | Specification coverage |
|---|---|
| v1 FR1: load CA information | Sections 3-5; T01. |
| v1 FR2: fetch certificate | Sections 5-7; T02-T06. |
| v1 FR3: verify certificate | Section 7; T07-T09. |
| v1 FR4: trusted recipient public key | Sections 2, 4, and 7. |
| v1 FR5: generate AES key | Section 8.1; T10. |
| v1 FR6: encrypt and serialize | Sections 8-9; T11-T14. |
| v1 FR7: CLI behaviour | Sections 5, 10, and 11; T17. |
| v1 local key files and self-test | Sections 5.3 and 10.2-10.3; T13, T16, T18. |
| v2 input, networking, and verification details | Sections 5-7. |
| v2 output lifecycle, setup, and additional tests | Sections 3, 9, 11, and 12. |

## 13. README and Completion Criteria

The README must state the Python version target, dependency installation command (`python -m pip install -r requirements.txt`), the PowerShell environment-variable setup using a placeholder (`$env:CRYPTO_USERNAME = "<default_username>"`), all commands in section 5.1, required file placement, output formats, overwrite-conflict behaviour, and the separation between offline tests and the explicit live self-test.

The software is complete when the listed modules and supporting files exist, all offline acceptance tests pass, expected failures are handled without secret disclosure or verification bypasses, output files match the exact byte formats, and live acceptance results are recorded accurately. Keep the requirements documents as source records; implement to this consolidated specification.

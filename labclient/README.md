# El Gamal and Certificates

A Python client with command-line and browser interfaces. It verifies a recipient's CA-signed certificate, generates a 256-bit AES key locally, and encrypts the key's base64 text using El Gamal. Only `get_certificate` is sent to the course server.

Start the graphical interface with `.\.venv\Scripts\python.exe gui.py`. In the Lab 5 layout, the received-key picker reads `../encrypted files from Perk/`; it also supports the older `encrypted files from TA/` folder beside the app. For image encryption/decryption, select an image or encrypted image and the matching plaintext AES-key text file. The recovered El Gamal AES-key file can be used for received images. New images use the course's nonce/ciphertext/tag format; decryption also supports the older `LAB4IMG1` format. All outputs go into `results/`.

Enter your username and the recipient's username before encrypting an image. An image named `image.jpg` is saved as `<recipient>_<your_username>_image.jpg.aes.enc`. The interface reports the exact saved filename. Repeated encryptions add `_2`, `_3`, and so on before the image extension.

## Setup

Use Python 3.11 or later. In PowerShell, from this project directory:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:CRYPTO_USERNAME = "<default_username>"
```

Replace the placeholder with your assigned default username. If the variable is absent or empty, the client prompts for it. The server configuration is at the top of `client.py`: plain TCP to `18.225.10.8:8080`, with a 30-second socket timeout.

In this workspace, the existing Python environment is one directory above `labclient/`: use `..\.venv\Scripts\python.exe` from this folder, or follow the top-level README. On another machine, run the setup commands above inside `labclient/` to create an independent environment.

Keep `Pre_installed_CA_information.txt` beside `client.py`. All input/output paths resolve relative to that directory, even when launched from another working directory.

## Encrypt a key

```powershell
.\.venv\Scripts\python.exe client.py
.\.venv\Scripts\python.exe client.py --recipient mperkin2
.\.venv\Scripts\python.exe client.py --help
```

The first command prompts for a recipient. The default username identifies the requester; the recipient's username selects the certificate. Recipient usernames permit letters, digits, underscores and hyphens; only the requester may also contain dots. Matching is case-sensitive.

Outputs:

| File | Format |
|---|---|
| `<recipient>_<default_username>_AES_key.txt` | Secret AES key as exactly 44 base64 ASCII bytes, with no newline. |
| `<recipient>_<default_username>_AES_enc_key.txt` | Eleven 12-character base64 lines, each ending in CRLF: 154 bytes total. Each line encodes a four-byte big-endian `sigma` followed by a four-byte big-endian `y2`. |
| `<recipient_username>_certificate.txt` | Exact downloaded bytes, saved before verification for inspection. |

Certificate checks must all pass before generating the key. A later download replaces the recipient's certificate file, including a certificate that fails verification. Repeated key-generation runs use matching `_2`, `_3`, etc. suffixes for the two output files instead of overwriting them. Ordinary output write failures trigger cleanup of only files created during that attempt; incomplete files are reported if cleanup fails. Two-file crash atomicity is not guaranteed.

## Offline tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Tests use synthetic keys, temporary directories and controlled socket responses. They do not connect to the course server or require your username or private-key file. The public sample certificate in protocol section 13.5 is verified against the supplied CA key.

## Explicit live self-test

Place `my_public_key.txt` and `my_private_key.txt` beside `client.py`. Each must contain a single unsigned decimal integer (surrounding whitespace is allowed). The former is the default username's public key; the latter is its private exponent. These files are unnecessary for normal encryption.

```powershell
.\.venv\Scripts\python.exe client.py --self-test
```

The self-test requests the default username's certificate, verifies both local keys against it, writes the normal outputs, rereads them, and checks exact recovery of the original AES key. It uses the same output-conflict policy. It runs only on explicit invocation and prints its result without printing secrets. `--self-test` and `--recipient` cannot be combined.

A new encryption or self-test creates fresh output files in `results/`, adding numeric suffixes when needed. See `tests/README.md` for the final regression-check results and test coverage.

Exit statuses: `0` for successful execution or a missing certificate in normal mode, `1` for operational/self-test failure, `2` for invalid CLI syntax, and `130` for cancellation. A missing certificate is a failure in self-test mode.

## Handling local secrets

Keep the private key, plaintext AES-key output and local username configuration out of shared repositories. `.gitignore` excludes these files; it does not remove files already tracked by Git. Never place real keys in tests. The generated ciphertext has no integrity tag; successful decryption parsing alone is not authentication. The lab uses small teaching parameters and is not suitable for protecting real secrets.

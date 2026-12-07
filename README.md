## Lab 5

This is the Lab 4 client with image encryption and decryption. The browser interface has **Encrypt image** and **Decrypt image** buttons. New images use the course's AES-256-GCM format and are saved as `<recipient>_<your_username>_<image_filename>.aes.enc`. Decryption also accepts the older `LAB4IMG1` format.

The `submission/` folder contains the three image-exchange deliverables requested in the Lab 5 handout:

| File | Purpose |
|---|---|
| `decrypted_vkanobay_mperkin2_image.jpg` | Image received from the instructor and decrypted locally. |
| `mperkin2_vkanobay_AES_enc_key.txt` | AES key encrypted to the instructor's verified El Gamal public key. |
| `mperkin2_vkanobay_image.jpg.aes.enc` | Image encrypted with that AES key in the course format. |

The two encrypted images were authenticated with their matching AES keys and matched their expected originals byte for byte. Plaintext AES keys and the private key are excluded from Git.

## Setup

The requirements, specification, and Codex interrogation remain at the top level. The runnable application, public configuration, and tests are in `labclient/`.

Use Python 3.11 or later. From this top-level folder:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
$env:CRYPTO_USERNAME = "<your_username>"
```

## Run in this workspace

From this top-level folder:

```powershell
.\.venv\Scripts\python.exe labclient\gui.py
```

This opens the graphical interface in your browser. To use the command-line interface:

```powershell
.\.venv\Scripts\python.exe labclient\client.py
```

New outputs are saved in `labclient/results/`. The private key is needed only to decrypt a received El Gamal key or run the live self-test. Keep it local in `labclient/my_private_key.txt`.

## Run the tests

```powershell
Push-Location labclient
..\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
Pop-Location
```

Tests use temporary files and leave your results unchanged.

## On another computer

Follow `labclient/README.md` for workflow details. The private-key file is local-only and is needed for received-key decryption and the live self-test, not normal encryption or offline tests.

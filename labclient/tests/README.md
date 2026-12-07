# Restored regression suite

Run from the project folder:

```powershell
.\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
```

The Lab 5 check on 2026-12-07 passed 40 tests, with additional cases exercised by subtests.

- `test_lab5.py`: trusted configuration, course sample certificate, signature and binding failures, TCP framing/fragmentation/errors, El Gamal arithmetic and round trips, CLI validation, current output filenames and numeric suffixes, and file safety.
- `test_decryption.py`: recovery of a received encrypted AES key using synthetic local keys, invalid keys, and preservation of source files.
- `test_gui.py`: current browser interface handlers and worker dispatch, Lab 5 received-file discovery, host/token checks, safe errors, busy-state handling, and overlapping-request prevention. These replace obsolete Tkinter-specific tests.
- `test_images.py`: authenticated image round trips in both supported formats, randomized ciphertext, filename collisions, wrong keys, and tampering.

All generated output is confined to temporary directories. No live server requests or browser windows are started. Tests do not read the user's private key or modify existing `results/` files. The public course sample certificate and CA information are used as a reference fixture. This run does not claim a fresh live-server or visual-browser test.

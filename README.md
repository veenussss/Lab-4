## Setup
The requirements, specification, and Codex interrogation remain at the top level. The runnable application, public configuration, protocol reference, and tests are in `labclient/`.

## Run in this workspace

From this top-level folder:

```powershell
.\.venv\Scripts\python.exe labclient\gui.py
```

This opens the graphical interface in your browser. To use the command-line interface:

```powershell
.\.venv\Scripts\python.exe labclient\client.py
```

Your existing local inputs and results were preserved in `labclient/`. New outputs are saved in `results/`.

## Run the tests

```powershell
Push-Location labclient
..\.venv\Scripts\python.exe -B -m unittest discover -s tests -v
Pop-Location
```

Tests use temporary files and leave your results unchanged.

## On another computer

Follow `labclient/README.md` to create a Python environment and install `cryptography`. The private-key file is local-only and is needed for received-key decryption and the live self-test, not normal encryption or offline tests.

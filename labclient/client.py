"""Command-line Python client. Run with --help for usage."""

import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import re
import sys

from aeskey import decode_key_text, generate_aes_key
from cert import load_ca_info, verify_certificate
from elgamal import decrypt_key_text, encrypt_key_text
from errors import ClientError
from protocol import get_certificate

SERVER_HOST = "18.225.10.8"
SERVER_PORT = 8080
SOCKET_TIMEOUT_SECONDS = 30
MAX_HEADER_BYTES = 1000
MAX_PAYLOAD_BYTES = 1048576
CA_INFO_FILENAME = "Pre_installed_CA_information.txt"
AES_KEY_FILENAME = "aes_key.txt"
CIPHERTEXT_FILENAME = "elgamal_encrypted.txt"
PUBLIC_KEY_FILENAME = "my_public_key.txt"
PRIVATE_KEY_FILENAME = "my_private_key.txt"
RESULTS_DIRNAME = "results"
TA_INPUT_DIRNAME = "encrypted files from TA"
BASE_DIR = Path(__file__).resolve().parent


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error can echo argument values containing secrets.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid command-line arguments; use --help for usage.\n")


def validate_username(value: str, *, recipient: bool = False) -> str:
    value = value.strip()
    pattern = r"[A-Za-z0-9_-]{1,32}" if recipient else r"[A-Za-z0-9_.-]{1,32}"
    if re.fullmatch(pattern, value) is None:
        role = "recipient" if recipient else "default"
        raise ClientError("input", f"Invalid {role} username format.")
    return value


def read_local_key(path: Path, p: int, role: str) -> int:
    try:
        text = path.read_bytes().decode("ascii").strip(" \t\r\n\v\f")
        if re.fullmatch(r"[0-9]+", text) is None:
            raise ValueError
        value = int(text)
        if not 1 <= value <= p - 1:
            raise ValueError
        return value
    except (OSError, UnicodeError, ValueError):
        raise ClientError("self_test", f"Cannot read a valid local {role} key.") from None


def check_output_paths(paths):
    for path in paths:
        # lexists also treats a dangling symlink as an existing destination.
        if os.path.lexists(path):
            raise ClientError("output_conflict", "An output already exists in results; move it before rerunning.")


def write_outputs(key_path: Path, key_bytes: bytes, ciphertext_path: Path, blob: bytes):
    """Reserve both destinations before writing; clean up only files we created."""
    _write_new_files((("AES-key", key_path, key_bytes), ("ciphertext", ciphertext_path, blob)))


def _write_new_files(outputs):
    check_output_paths(tuple(path for _, path, _ in outputs))
    created = []
    try:
        with ExitStack() as stack:
            streams = []
            for role, path, data in outputs:
                stream = path.open("xb")
                created.append((role, path))
                streams.append(stack.enter_context(stream))
            for stream, (_, _, data) in zip(streams, outputs):
                if stream.write(data) != len(data):
                    raise OSError("Incomplete output write")
    except (OSError, KeyboardInterrupt) as error:
        incomplete = []
        for role, path in created:
            try:
                path.unlink(missing_ok=True)
            except OSError:
                incomplete.append(role)
        if incomplete:
            raise ClientError("file_io", "Incomplete output remains: " + ", ".join(incomplete) + ".") from None
        if isinstance(error, KeyboardInterrupt):
            raise
        if isinstance(error, FileExistsError):
            raise ClientError("output_conflict", "An output already exists; nothing was overwritten.") from None
        raise ClientError("file_io", "Could not finish writing outputs; new files were removed.") from None


def results_directory() -> Path:
    path = BASE_DIR / RESULTS_DIRNAME
    try:
        path.mkdir(exist_ok=True)
    except OSError:
        raise ClientError("file_io", "Cannot create or access the results folder.") from None
    return path


def decrypt_file(source: Path, *, report=print) -> Path:
    """Decrypt a received Lab 4 key file locally, without a server request."""
    source = Path(source)
    if not source.is_absolute():
        source = BASE_DIR / source
    ca = load_ca_info(BASE_DIR / CA_INFO_FILENAME)
    try:
        a = read_local_key(BASE_DIR / PRIVATE_KEY_FILENAME, ca.p, "private")
        beta = read_local_key(BASE_DIR / PUBLIC_KEY_FILENAME, ca.p, "public")
    except ClientError:
        raise ClientError("decryption", "Cannot read valid local key files.") from None
    if pow(ca.alpha, a, ca.p) != beta:
        raise ClientError("decryption", "The local public and private keys do not match.")
    try:
        with source.open("rb") as stream:
            blob = stream.read(155)  # A valid file is exactly 154 bytes; cap input.
    except OSError:
        raise ClientError("file_io", "Cannot read the selected encrypted file.") from None
    report("Decrypting the selected file with your local private key...")
    try:
        recovered = decrypt_key_text(blob, ca.p, a)
    except ClientError:
        raise ClientError("decryption", "Could not recover valid AES key text. Check the file format and recipient key.") from None
    output = results_directory() / (source.name + ".decrypted.txt")
    _write_new_files((("decrypted key", output, recovered.encode("ascii")),))
    report("Decrypted key saved in results. Key contents are not displayed.")
    return output


def _run(args):
    if args.decrypt is not None:
        decrypt_file(Path(args.decrypt))
        return 0
    default = os.environ.get("CRYPTO_USERNAME", "").strip()
    if not default:
        default = input("Default username: ")
    default = validate_username(default)
    recipient_name = default if args.self_test else args.recipient
    if recipient_name is None:
        recipient_name = input("Recipient username: ")
    run_workflow(default, recipient_name, self_test=args.self_test)
    return 0


def run_workflow(default: str, recipient_name: str, *, self_test: bool = False,
                 report=print) -> bool:
    """Shared CLI/GUI operation; no prompts or global stdout redirection.

    Return False for a missing certificate in normal mode, True on completion.
    All reported text is safe to display; expected failures raise ClientError.
    """
    default = validate_username(default)
    if self_test:
        recipient_name = default
    recipient_name = validate_username(recipient_name, recipient=True)
    ca = load_ca_info(BASE_DIR / CA_INFO_FILENAME)
    raw = get_certificate(SERVER_HOST, SERVER_PORT, default, recipient_name,
                          SOCKET_TIMEOUT_SECONDS, MAX_HEADER_BYTES, MAX_PAYLOAD_BYTES)
    if raw is None:
        if self_test:
            raise ClientError("self_test", "No certificate is available for the self-test.")
        report("no certificate for that user")
        return False
    try:
        (results_directory() / f"{recipient_name}_certificate.txt").write_bytes(raw)
    except OSError:
        raise ClientError("file_io", "Cannot save the downloaded certificate.") from None
    if not self_test:
        report("Certificate fetched and saved.")
    recipient = verify_certificate(raw, recipient_name, ca)
    if not self_test:
        for check in ("format", "signature", "username", "parameters", "public-key range"):
            report(f"Certificate {check} check passed.")
    if self_test:
        local_public = read_local_key(BASE_DIR / PUBLIC_KEY_FILENAME, ca.p, "public")
        a = read_local_key(BASE_DIR / PRIVATE_KEY_FILENAME, ca.p, "private")
        if local_public != recipient.beta or pow(ca.alpha, a, ca.p) != recipient.beta:
            raise ClientError("self_test", "Local keys do not match the verified certificate.")

    output_dir = results_directory()
    suffix = ""
    number = 1
    while True:
        key_path = output_dir / f"{recipient_name}_{default}_AES_key{suffix}.txt"
        cipher_path = output_dir / f"{recipient_name}_{default}_AES_enc_key{suffix}.txt"
        if not key_path.exists() and not cipher_path.exists():
            break
        number += 1
        suffix = f"_{number}"
    if not self_test:
        report("Generating and encrypting the AES key...")
    raw_key, key_text = generate_aes_key()
    blob = encrypt_key_text(key_text, recipient)
    write_outputs(key_path, key_text.encode("ascii"), cipher_path, blob)
    if self_test:
        try:
            stored_key = key_path.read_bytes()
            stored_blob = cipher_path.read_bytes()
        except OSError:
            raise ClientError("self_test", "Cannot reread the generated outputs.") from None
        recovered = decrypt_key_text(stored_blob, ca.p, a)
        if (len(stored_key) != 44 or stored_key != key_text.encode("ascii")
                or recovered != key_text or decode_key_text(recovered) != raw_key):
            raise ClientError("self_test", "Recovered key does not match the original.")
        report("Self-test passed.")
    else:
        report("AES key and encrypted key saved in results.")
    return True


def main(argv: list[str] | None = None) -> int:
    parser = SafeArgumentParser(description="Verify a certificate and El Gamal-encrypt a locally generated AES key.")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--recipient", metavar="USERNAME", help="recipient username; prompt when omitted")
    group.add_argument("--self-test", action="store_true", help="explicit live round trip using the default username's local keys")
    group.add_argument("--decrypt", metavar="FILE", help="decrypt a received Lab 4 key file locally into results")
    try:
        args = parser.parse_args(argv)
    except SystemExit as error:
        return int(error.code)
    try:
        return _run(args)
    except ClientError as error:
        message = f"Self-test failed: {error.category}." if args.self_test else f"{error.category}: {error.message}"
        print(message, file=sys.stderr)
        return 1
    except EOFError:
        print("input: No username input was available.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Cancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())

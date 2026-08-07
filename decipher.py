from getpass import getpass
from pathlib import Path
import sys
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from PIL import Image

SALT_SIZE = 16
IV_SIZE = 16
KEY_SIZE = 32
PBKDF2_ITERATIONS = 100_000

def extract_encrypted_data(image_path: Path) -> bytes:
    """Read the encrypted payload from alpha-channel bits in a PNG image."""
    with Image.open(image_path) as source:
        image = source.convert("RGBA")

    alpha_values = (pixel[3] for pixel in image.getdata())
    bits = ["1" if alpha >= 250 else "0" for alpha in alpha_values]

    if len(bits) < 32:
        raise ValueError("Image is too small to contain a message header.")

    payload_bit_length = int("".join(bits[:32]), 2)
    if payload_bit_length == 0 or payload_bit_length % 8:
        raise ValueError("The embedded message length is invalid.")
    if 32 + payload_bit_length > len(bits):
        raise ValueError("The image does not contain the complete embedded message.")

    payload_bits = "".join(bits[32 : 32 + payload_bit_length])
    return bytes(int(payload_bits[index : index + 8], 2) for index in range(0, len(payload_bits), 8))


def decrypt(encrypted_data: bytes, password: str) -> str:
    """Decrypt data formatted as salt + IV + AES-256-CBC ciphertext."""
    if len(encrypted_data) < SALT_SIZE + IV_SIZE + algorithms.AES.block_size // 8:
        raise ValueError("Encrypted data is incomplete.")

    salt = encrypted_data[:SALT_SIZE]
    iv = encrypted_data[SALT_SIZE : SALT_SIZE + IV_SIZE]
    ciphertext = encrypted_data[SALT_SIZE + IV_SIZE :]

    key = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
        backend=default_backend(),
    ).derive(password.encode("utf-8"))

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plaintext = decryptor.update(ciphertext) + decryptor.finalize()

    try:
        plaintext = padding.PKCS7(algorithms.AES.block_size).unpadder()
        return (plaintext.update(padded_plaintext) + plaintext.finalize()).decode("utf-8")
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError("Unable to decrypt the message. Check the AES key.") from error

def main() -> None:
    # Permit messages containing characters unavailable in a legacy Windows code page.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    image_path = Path(__file__).with_name("output.png")
    if not image_path.is_file():
        raise FileNotFoundError(f"Image not found: {image_path}")

    password = getpass("Enter AES key: ")
    if not password:
        raise ValueError("An AES key is required.")

    encrypted_data = extract_encrypted_data(image_path)
    print("\nDecrypted message:\n")
    print(decrypt(encrypted_data, password))

if __name__ == "__main__":
    try:
        main()
    except (FileNotFoundError, ValueError) as error:
        print(f"Error: {error}")
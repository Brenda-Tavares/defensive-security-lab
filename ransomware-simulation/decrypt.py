from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken


TARGET_DIRECTORY = Path(__file__).resolve().parent / "test_files"


def load_key():
    key_path_input = input("Enter the path to key.key: ").strip()

    if not key_path_input:
        raise ValueError("A key file path is required.")

    key_path = Path(key_path_input).expanduser()

    if not key_path.is_absolute():
        key_path = Path.cwd() / key_path

    if not key_path.is_file():
        raise FileNotFoundError(f"Key file not found: {key_path}")

    with key_path.open("rb") as key_file:
        return key_file.read()


def find_files(directory):
    if not directory.is_dir():
        raise FileNotFoundError(f"Test directory not found: {directory}")

    return sorted(
        path
        for path in directory.rglob("*")
        if path.is_file()
        and not path.is_symlink()
        and not path.name.endswith(".key")
    )


def decrypt_file(file_path, fernet):
    with file_path.open("rb") as encrypted_file:
        encrypted_data = encrypted_file.read()

    decrypted_data = fernet.decrypt(encrypted_data)

    with file_path.open("wb") as output_file:
        output_file.write(decrypted_data)


def main():
    fernet = Fernet(load_key())
    files = find_files(TARGET_DIRECTORY)

    if not files:
        print(f"No files found in {TARGET_DIRECTORY}")
        return

    decrypted_count = 0
    skipped_count = 0

    for file_path in files:
        try:
            decrypt_file(file_path, fernet)
        except InvalidToken:
            print(f"Skipped: {file_path} is not encrypted with this key.")
            skipped_count += 1
        else:
            print(f"Decrypted: {file_path}")
            decrypted_count += 1

    print(
        f"\nDecryption complete. "
        f"Decrypted {decrypted_count} file(s); skipped {skipped_count}."
    )


if __name__ == "__main__":
    main()
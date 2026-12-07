import os
import json
import base64
import hashlib
import getpass
from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad

VAULT_FILE = "vault_data.json"


# ============================================================
# 1. PASSWORD HASHING (PBKDF2-HMAC-SHA256)
# ============================================================
def hash_master_password(password: str, salt: bytes) -> str:
    """Derives a 256-bit hash from the master password using PBKDF2."""
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return base64.b64encode(dk).decode("utf-8")


def derive_aes_key(password: str, salt: bytes) -> bytes:
    """Derives a 16-byte (128-bit) AES encryption key from the password."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000, dklen=16)


# ============================================================
# 2. AES ENCRYPTION & DECRYPTION (AES-128 CBC)
# ============================================================
def encrypt_secret(plain_text: str, aes_key: bytes) -> dict:
    """Encrypts plaintext using AES-CBC with a random IV."""
    iv = get_random_bytes(16)
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    cipher_bytes = cipher.encrypt(pad(plain_text.encode("utf-8"), AES.block_size))
    return {
        "iv": base64.b64encode(iv).decode("utf-8"),
        "ciphertext": base64.b64encode(cipher_bytes).decode("utf-8"),
    }


def decrypt_secret(encrypted_obj: dict, aes_key: bytes) -> str:
    """Decrypts an AES-CBC ciphertext back to plaintext."""
    iv = base64.b64decode(encrypted_obj["iv"])
    cipher_bytes = base64.b64decode(encrypted_obj["ciphertext"])
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    plain_bytes = unpad(cipher.decrypt(cipher_bytes), AES.block_size)
    return plain_bytes.decode("utf-8")


# ============================================================
# 3. VAULT STORAGE HELPERS
# ============================================================
def load_vault() -> dict:
    if not os.path.exists(VAULT_FILE):
        return {}
    with open(VAULT_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_vault(data: dict) -> None:
    with open(VAULT_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


# ============================================================
# 4. MAIN APPLICATION FLOW
# ============================================================
def setup_or_login() -> tuple[dict, bytes]:
    vault = load_vault()

    if not vault:
        print("=== Welcome! First-Time Vault Setup ===")
        while True:
            pw1 = input("Create Master Password: ").strip()
            pw2 = input("Confirm Master Password: ").strip()
            if pw1 and pw1 == pw2:
                break
            print("Passwords do not match or are empty. Try again.\n")

        salt = get_random_bytes(16)
        vault = {
            "salt": base64.b64encode(salt).decode("utf-8"),
            "password_hash": hash_master_password(pw1, salt),
            "items": [],
        }
        save_vault(vault)
        print("Vault created successfully! Master password saved as a salted hash.\n")
        return vault, derive_aes_key(pw1, salt)

    print("=== Secure Vault Login ===")
    salt = base64.b64decode(vault["salt"])
    for attempt in range(3):
        pw = input("Enter Master Password: ").strip()
        if hash_master_password(pw, salt) == vault["password_hash"]:
            print("Login successful! Vault unlocked.\n")
            return vault, derive_aes_key(pw, salt)
        print(f"Wrong password ({2 - attempt} attempts left).\n")

    print("Too many failed attempts. Exiting.")
    exit(1)


def main():
    vault, aes_key = setup_or_login()

    while True:
        print("----------------------------------------")
        print("1. Add Secret (Password / Note)")
        print("2. View All Stored Items (Encrypted)")
        print("3. Decrypt & Read an Item")
        print("4. Delete an Item")
        print("5. Exit & Lock Vault")
        choice = input("Choose an option (1-5): ").strip()

        if choice == "1":
            title = input("Title (e.g. Gmail, WiFi, Secret Note): ").strip()
            secret = input("Secret Text / Password: ").strip()
            if not title or not secret:
                print("Title and secret cannot be empty.")
                continue

            encrypted = encrypt_secret(secret, aes_key)
            vault["items"].append({
                "title": title,
                "iv": encrypted["iv"],
                "ciphertext": encrypted["ciphertext"],
            })
            save_vault(vault)
            print(f"Saved '{title}'! Stored ciphertext: {encrypted['ciphertext']}")

        elif choice == "2":
            items = vault.get("items", [])
            if not items:
                print("Vault is empty.")
            else:
                print("\n--- Stored Encrypted Items ---")
                for idx, item in enumerate(items, start=1):
                    print(f"{idx}. {item['title']} -> [Encrypted]: {item['ciphertext']}")

        elif choice == "3":
            items = vault.get("items", [])
            if not items:
                print("Vault is empty.")
                continue
            for idx, item in enumerate(items, start=1):
                print(f"{idx}. {item['title']}")
            try:
                num = int(input("Enter item number to decrypt: "))
                selected = items[num - 1]
                plain = decrypt_secret(selected, aes_key)
                print(f"\n[Decrypted] {selected['title']}: {plain}")
            except (ValueError, IndexError):
                print("Invalid item number.")

        elif choice == "4":
            items = vault.get("items", [])
            if not items:
                print("Vault is empty.")
                continue
            for idx, item in enumerate(items, start=1):
                print(f"{idx}. {item['title']}")
            try:
                num = int(input("Enter item number to delete: "))
                removed = items.pop(num - 1)
                save_vault(vault)
                print(f"Deleted '{removed['title']}'.")
            except (ValueError, IndexError):
                print("Invalid item number.")

        elif choice == "5":
            print("Vault locked. Goodbye!")
            break
        else:
            print("Invalid choice, please enter 1-5.")


if __name__ == "__main__":
    main()

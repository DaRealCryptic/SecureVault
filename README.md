## SecureVault CLI

`securevault.py` is a lightweight command line + web tool that encrypts user data with UUID-derived keys, per-record nonces, and AES-GCM via the `cryptography` library. A master password gates access to the vault.

### Quick Start

```bash
# Install dependency
pip install cryptography

# Initialize a vault (creates vault.json by default)
python3 securevault.py init

# Create or update secrets
python3 securevault.py add email --data "secret@example.com"
python3 securevault.py update email --data "new@example.com"

# List, read, and delete secrets
python3 securevault.py list
python3 securevault.py read email
python3 securevault.py delete email

# Rotate the master password (will re-encrypt every record)
python3 securevault.py change-password

# Start the local web UI (prompts for the password in the browser)
python3 securevault.py web --host 127.0.0.1 --port 8080
```

Omit `--password` to be prompted securely. Use `--store` to point to a different vault file if you manage multiple vaults.

### Web UI

Run `python3 securevault.py web` and open the printed URL. If no vault exists yet you can initialize it directly through the setup form. Afterward you can:
- review existing aliases, creation/updated timestamps, and inspect decrypted values;
- add, update, or delete entries;
- rotate the master password from the browser;
- log out to clear the in-memory session key.

### Implementation Notes

- Master passwords are stretched with PBKDF2 (200k iterations) and re-encryption on password changes preserves existing records.
- AES-GCM provides authenticated encryption (confidentiality + integrity) per record; install the dependency with `pip install cryptography`.
- Existing version 1 and 2 vaults are automatically migrated to the new format on first unlock.
- The web UI ships with a retro CRT-inspired theme layered in pure CSS for atmosphere.

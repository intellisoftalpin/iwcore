# iwcore

[![Crates.io](https://img.shields.io/crates/v/iwcore.svg)](https://crates.io/crates/iwcore)
[![Documentation](https://img.shields.io/docsrs/iwcore)](https://docs.rs/iwcore/latest/iwcore/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![CI](https://github.com/intellisoftalpin/iwcore/actions/workflows/ci.yml/badge.svg)](https://github.com/intellisoftalpin/iwcore/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/intellisoftalpin/iwcore/branch/main/graph/badge.svg)](https://codecov.io/gh/intellisoftalpin/iwcore)

**IntelliWallet Core** (`iwcore`) is an open-source **Rust password manager library**: a small, embeddable engine for building secure password managers and digital vaults. It bundles authenticated encryption (**XChaCha20-Poly1305 + Argon2id**), encrypted SQLite storage, backups, search, and password generation behind a clean API.

It is the storage and cryptography engine behind **[IntelliWallet](https://intelliwallet.io/)**, a free cross-platform password manager available on [Google Play](https://play.google.com/store/apps/details?id=com.nyxbull.nswallet) and the [App Store](https://apps.apple.com/app/intelliwallet/id6744400972).

The core is **open by design**: anyone can audit exactly how IntelliWallet protects your data, and anyone can use `iwcore` to build their own client or an alternative to IntelliWallet.

## Contents

- [Features](#features)
- [Security](#security)
- [Open Source](#open-source)
- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#opening-an-existing-wallet)
- [Passkeys](#passkeys)
- [Credential Exchange (CXF)](#credential-exchange-cxf)
- [Field Types](#field-types)
- [Supported Languages](#supported-languages)
- [License](#license)

## Features

- **Authenticated Encryption** - XChaCha20-Poly1305 (AEAD) over a per-vault Data Encryption Key, wrapped by an Argon2id-derived key; unique nonce per value and built-in tamper detection
- **SQLite Storage** - Reliable database storage with full ACID compliance
- **Hierarchical Organization** - Organize items in folders with drag-and-drop support
- **Passkeys** - A complete WebAuthn authenticator core (ES256): registration, sign-in, the PRF extension, Android's WebAuthn JSON and origin checks, stored in the vault and usable from platform autofill providers
- **Credential Exchange (CXF)** - Import and export of the whole vault in the FIDO Credential Exchange Format 1.0, to move in from and out to other password managers
- **Custom Field Types** - 23 built-in field types (email, password, credit card, passkey, etc.) plus custom labels
- **Delete & Restore** - Soft-delete with full undo capability for items and fields
- **Backup & Restore** - ZIP-based backup with versioning, auto-cleanup, and integrity verification
- **Multi-language Support** - 11 languages included
- **Password Generator** - Random, pattern-based, and memorable password generation
- **Search** - Full-text search across item names and field values
- **Export** - Data export with PDF item model support
- **Database Maintenance** - Compact/optimize database by purging deleted records

## Security

iwcore protects item names and field values with modern authenticated encryption:

- **XChaCha20-Poly1305 (AEAD)** encrypts every value with a unique random nonce, so identical plaintext never yields identical ciphertext, and any tampering is detected on decryption.
- **Per-vault Data Encryption Key (DEK).** A random 256-bit DEK encrypts all data. The DEK is stored wrapped (encrypted) under a Key Encryption Key derived from the master password with **Argon2id** (memory-hard, per-vault random salt, parameters stored per vault). Password verification is simply "can we unwrap the DEK", so there is no separate verifier to attack.
- **Cheap password changes and future hardening.** Changing the master password (or raising the Argon2id cost in a future release) only re-wraps the DEK; stored data is never re-encrypted.
- **In-memory keys are zeroized** when the wallet is locked or dropped.
- **Newly created vaults are born with this scheme.**

## Open Source

We believe the security of a password manager should be **verifiable, not taken on trust**. That is why the core of IntelliWallet is open source:

- **Auditable.** Anyone can read exactly how vaults are encrypted, how keys are derived, and how data is stored. No black boxes around your passwords, security through transparency, not obscurity.
- **Reusable.** `iwcore` is a standalone, MIT-licensed library. You are free to use it to build your own password manager or an alternative client to IntelliWallet.
- **Improvable.** Anyone can propose enhancements, open a pull request, or fork the project. The library grows with its community.
- **Yours for the long run.** Because the storage format and cryptography are open, you can always recover and use your data independently, regardless of the future of the IntelliWallet app or [IntelliSoftAlpin eG](https://intellisoftalpin.com). Your vault outlives any single product or company.
- **Standard cryptography.** We rely on well-reviewed primitives from the Rust community (XChaCha20-Poly1305, Argon2id) rather than home-grown schemes.

Found a security issue? Responsible disclosure is appreciated, please open an issue or get in touch.

## Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
iwcore = "0.6"
```

Or use cargo:

```bash
cargo add iwcore
```

## Quick Start

```rust
use iwcore::Wallet;
use std::path::Path;

// Create a new wallet
let mut wallet = Wallet::create(Path::new("./my_wallet"), "my_password", "en")?;

// Add an item
let item_id = wallet.add_item("My Email", "document", false, None)?;

// Add fields to the item
wallet.add_field(&item_id, "MAIL", "user@example.com", None)?;
wallet.add_field(&item_id, "PASS", "secret123", None)?;

// Search for items
let results = wallet.search("email")?;
for result in results {
    println!("Found: {}", result.item.name);
}

// Close the wallet
wallet.close();
```

## Opening an Existing Wallet

```rust
use iwcore::Wallet;
use std::path::Path;

let mut wallet = Wallet::open(Path::new("./my_wallet"))?;

// Unlock with password
if wallet.unlock("my_password")? {
    let items = wallet.get_items()?;
    for item in items {
        println!("{}: {}", item.item_id, item.name);
    }
}

wallet.close();
```

## Item & Field Management

```rust
// Create folders and items
let folder_id = wallet.add_item("Work", "folder", true, None)?;
let item_id = wallet.add_item("Server Login", "document", false, Some(&folder_id))?;

// Add, update, copy, move fields
let field_id = wallet.add_field(&item_id, "USER", "admin", None)?;
wallet.update_field(&field_id, "root", None)?;
wallet.copy_field(&item_id, &field_id, &other_item_id)?;
wallet.move_field(&item_id, &field_id, &other_item_id)?;

// Move and copy items
wallet.move_item(&item_id, &new_folder_id)?;
let copy_id = wallet.copy_item(&item_id)?;

// Soft-delete and restore
wallet.delete_item(&item_id)?;
let deleted = wallet.get_deleted_items()?;
wallet.undelete_item(&item_id)?;

wallet.delete_field(&item_id, &field_id)?;
let deleted_fields = wallet.get_deleted_fields()?;
wallet.undelete_field(&item_id, &field_id)?;

// Purge all soft-deleted records permanently
let (purged_items, purged_fields) = wallet.compact()?;
```

## Password Management

```rust
// Change wallet password (re-wraps the data key; stored data is untouched, effectively instant)
wallet.change_password("new_secure_password")?;

// Check password without unlocking
let valid = wallet.check_password("my_password")?;

// Lock/unlock session
wallet.lock();
assert!(!wallet.is_unlocked());
wallet.unlock("my_password")?;
```

## Password Generation

```rust
use iwcore::{
    generate_password, generate_clever_password, generate_memorable_password,
    PasswordOptions, MemorableOptions, MemorableCaps,
};

// Random password with options
let options = PasswordOptions {
    lowercase: true,
    uppercase: true,
    digits: true,
    special: true,
    length: 16,
};
let password = generate_password(&options);

// Pattern-based password (A=uppercase, a=lowercase, 0=digit, @=special)
let password = generate_clever_password("Aaaa0000@@");

// Memorable password, e.g. "Garden7-River4-Maple2-Stone9"
let memorable = generate_memorable_password(&MemorableOptions {
    num_words: 4,
    digits_per_word: 1,
    separator: "-".to_string(),
    prefix: String::new(),
    caps: MemorableCaps::First,
});
```

## Backup & Restore

```rust
use iwcore::{Wallet, BackupManager};
use std::path::Path;

let wallet = Wallet::open(Path::new("./my_wallet"))?;

// Create backup (automatically checkpoints WAL for data consistency)
let backup_mgr = BackupManager::new(Path::new("./backups"));
let backup_path = backup_mgr.create_backup(wallet.database()?, true)?;

// List and manage backups
let backups = backup_mgr.list_backups()?;
let latest = backup_mgr.get_latest_backup()?;

// Verify backup integrity
backup_mgr.verify_backup(&backup_path)?;

// Restore backup
backup_mgr.restore_backup(&backup_path, Path::new("./restored.dat"))?;

// Cleanup old backups
backup_mgr.cleanup_old_backups(5)?;
backup_mgr.cleanup_auto_backups(3, 30)?;
```

Backups carry the database version, so newer backups are correctly rejected by older
versions, while newer versions can read and migrate older backups on restore.

Upgrading a v5 vault to v6 leaves a snapshot of the old file
(`nswallet.pre-v6.bak`) in the wallet folder. Once the upgraded vault is
unlocked and a v6 backup exists, `wallet.retire_pre_v6_snapshot(backup_folder)?`
deletes it (`wallet.has_pre_v6_snapshot()` tells whether it is still there).

## Passkeys

A passkey is stored as a `PKEY` field on a login item. Its private key and PRF
secrets never leave through the public field API: `get_fields` and friends show
a secret-free summary, and exports print `Passkey · <site> · <user>`.

```rust
use iwcore::passkey::{json, sign};

// A site asks to create a passkey (Android hands over WebAuthn JSON):
let options = json::CreationOptions::parse(&request_json)?;
let registration = sign::register(&sign::RegisterInput {
    rp_id: "example.com",
    user_name: &options.user_name,
    user_display_name: &options.user_display_name,
    user_handle: &options.user_id,
    exclude_credentials: &options.exclude_credentials,
    held_credential_ids: &held,   // ids the vault already holds
    user_verified: true,          // after a biometric / passcode check
    now: unix_seconds,
})?;

// Stage it in the AutoFill journal until the app drains it into the vault
// (the stored record, private key included, never comes back to the caller):
let pending = registration.pending_record(&options.rp_name, unix_seconds)?;

// Sign in. What is signed depends on the caller: a privileged browser may hand
// over its own clientDataHash; for a native app (android:apk-key-hash: origin)
// a supplied hash is refused and clientDataJSON is always built here.
let request = json::RequestOptions::parse(&request_json)?;
let cd = json::client_data(json::Ceremony::Get, &request.challenge, &origin, app_package, browser_hash)?;
let assertion = sign::assert(&registration.record, "example.com", &cd.hash, true)?;

// What the app may show:
for p in wallet.list_passkeys()? {
    println!("{} · {}", p.rp_id, p.user_name);
}
```

The same origin rules serve password AutoFill on Android:
`origin::app_allowed_for_domain` lets a native app fill a saved login only when
`https://<registrable domain>/.well-known/assetlinks.json`
(`origin::login_assetlinks_url`) grants it `get_login_creds`, and
`origin::web_domain_matches_url` checks a privileged browser's `webDomain`
against the saved URL by registrable domain (full Public Suffix List). Fetching
the file is the app's job; deciding is done here.

Fixed choices: ES256 only, attestation `none` with IntelliWallet's AAGUID
`a2117fe2-e236-40fa-9481-ca437bd8b94e`, sign counter 0, backup eligible and
backed up. PRF (`hmac-secret`) is answered from secrets created with every
passkey and kept through every import and export. The exact bytes are pinned by
`testdata/passkey-vectors.json`.

## Credential Exchange (CXF)

```rust
use iwcore::cxf::{export::ExportOptions, import::ImportOptions};

// Moving in: preview first (writes nothing), then import.
let preview = wallet.preview_cxf(&payload)?;
let report = wallet.import_cxf(&payload, &ImportOptions { backup_folder: backups.into() })?;

// Moving out: the whole vault, losslessly.
let cxf = wallet.export_cxf(&ExportOptions::default())?;

// Or chosen entries only (no folders); PDF/CSV/JSON/XML work the same way.
let one = wallet.export_cxf_items(&[item_id.clone()])?;
let pdf = wallet.export_pdf_items(&[item_id])?;
```

An import takes an automatic backup, writes everything in one transaction,
never modifies existing items, and skips duplicates, so importing the same data
twice adds nothing.

## Custom Labels

```rust
// Add a custom field type
wallet.add_label("CUST", "Custom Field", "text", "tag")?;

// Update label properties
wallet.update_label_name("CUST", "My Custom Field")?;
wallet.update_label_icon("CUST", "star")?;

// Delete custom label
wallet.delete_label("CUST")?;
```

## Field Types

iwcore supports 23 built-in field types:

| Code | Name | Value Type |
|------|------|------------|
| MAIL | Email | email |
| PASS | Password | password |
| NOTE | Note | text |
| LINK | Link | link |
| ACNT | Account | text |
| CARD | Card | text |
| NAME | Name | text |
| PHON | Phone | phone |
| PINC | PIN | text |
| USER | Username | text |
| OLDP | Old Password | password |
| DATE | Date | date |
| TIME | Time | time |
| EXPD | Expiry Date | date |
| SNUM | Serial Number | text |
| ADDR | Address | text |
| SQUE | Secret Question | text |
| SANS | Secret Answer | text |
| 2FAC | 2FA | text |
| SEED | Seed Phrase | text |
| CVVC | CVV | password |
| WIFI | Wi-Fi Password | password |
| PKEY | Passkey | password (masked; see [Passkeys](#passkeys)) |

## Supported Languages

- English (en)
- German (de)
- Russian (ru)
- Ukrainian (uk)
- Polish (pl)
- Portuguese (pt)
- Belarusian (be)
- Bulgarian (bg)
- Hindi (hi)
- Catalan (ca)
- Spanish (es)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Links

- [IntelliWallet](https://intelliwallet.io/) - the password manager built on this library
- [IntelliWallet on Google Play](https://play.google.com/store/apps/details?id=com.nyxbull.nswallet)
- [IntelliWallet on the App Store](https://apps.apple.com/app/intelliwallet/id6744400972)
- [Documentation](https://docs.rs/iwcore)
- [Repository](https://github.com/intellisoftalpin/iwcore)
- [IntelliSoftAlpin eG](https://intellisoftalpin.com) - the company behind IntelliWallet

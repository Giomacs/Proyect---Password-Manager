# Secure Password Manager

An offline Windows desktop password manager developed for ICS0022 Secure Programming at Tallinn University of Technology. The application stores credentials in authenticated encrypted local vaults. Local application profiles are independent; they are not Windows accounts or network identities.

## Requirements and running the application

- Windows with the .NET 10 SDK (development SDK: 10.0.401).
- A writable local application-data directory.
- NuGet access for the initial dependency restore if packages are not already cached. The running application does not require network access.

From the repository root:

```powershell
dotnet restore SecurePasswordManager.sln
dotnet build SecurePasswordManager.sln -c Release
dotnet test SecurePasswordManager.sln -c Release
```

Run the compiled WPF application:

```powershell
.\src\PasswordManager.App\bin\Release\net10.0-windows\PasswordManager.App.exe
```

The default profile is selected at launch. Use **Switch profile** while locked to select or create another local profile. Command-line selection is also supported (`--profile example-user`). Create a vault with a master password of at least 12 characters. An optional different alternative password opens an independent decoy compartment containing synthetic entries. Existing vaults without an alternative password can enroll one from the locked screen using the original master password. Back up the entire profile before enrollment.

The unlocked interface supports listing, searching, adding, editing, deleting and explicitly copying passwords. Leaving the edit password field empty preserves the existing password. Passwords are not displayed in the entry list. The clipboard is cleared on a best-effort basis after ten seconds, on locking and on normal exit; unrelated clipboard contents are preserved unless identical to the password. Windows clipboard history and synchronization exclusion are requested. Third-party clipboard monitors are outside the application's control.

## Architecture

- `src/PasswordManager.App`: WPF views, profile selection, password input and native clipboard integration.
- `src/PasswordManager.Core`: validation, cryptography, authenticated storage, session authorization, authentication state and auditing.
- `tests/PasswordManager.Core.Tests`: xUnit tests for valid and invalid inputs, cryptography, storage, tampering, memory cleanup, profile isolation, authentication and auditing.

Argon2id derives a 256-bit key-encryption key (default 64 MiB, three iterations, one lane, 16-byte random salt). A separate random 256-bit vault key encrypts individual records and the index using AES-256-GCM. The index authenticates record identities and ciphertext fingerprints. An optional alternative compartment uses a separate key and salt. Only the authenticated compartment is accessible. The active key is protected in process-scoped Windows memory between uses; owned transient secret buffers are erased. Each record operation reads the current file instead of relying on a cached vault. File notifications and five-second periodic checks revoke access after unexpected changes.

Retry state persists using current-user DPAPI. The demonstration policy reaches a five-year cap on the 28th consecutive failed attempt; attempts during cooldown are rejected without incrementing it. This intentionally extreme policy can deny access to the legitimate owner. Do not exercise it on a real vault. The audit history contains fixed event codes, timestamps, outcomes and HMAC chain data, never credential values or the selected compartment. Up to 256 events and 256 KiB are retained; rotation discards older entries. An audit failure is reported separately from credential transaction results.

## Storage and backups

Default location: `%LOCALAPPDATA%\SecurePasswordManager`. Named profiles use `profiles\profile-<name>` beneath that directory. A profile stores `vault.spm`, `vault.initialized`, `vault.auth`, `vault.lock` and `audit\` (including `security.jsonl` and `audit.key`). File permissions restrict protected storage to the Windows user and SYSTEM. Close all instances before backing up the complete profile directory. Restore matching files together; DPAPI state is tied to the Windows account and path context. Copying a vault alone to a different machine/account is not a supported migration procedure. If files are missing or invalid, restore a known-good matching backup instead of recreating the vault. Never commit runtime data, memory dumps or audit keys.

## Verification

The automated suite has 242 declared cases. Run the full suite on Windows; the actual result is determined by the test runner. For a reproducible security review with build output, coverage, analyzer checks and dependency audit:

```powershell
powershell.exe -NoProfile -File .\scripts\Verify-Checkpoint3.ps1
```

See [verification instructions](docs/checkpoint3-verification.md) for interpreting the output and manual checks. See [report draft](docs/checkpoint3-report.md) for the security design and limitations. The [initial design](docs/checkpoint1-design.md) is a historical document, not a description of every current feature.

## Security boundaries

This application protects against unauthorized reading of encrypted files, ordinary restart-based retry bypasses, cross-profile record access through application interfaces and persistent file tampering during an active session. It does not defend against an administrator or malware controlling the same Windows account, offline guessing against stolen ciphertext, complete rollback while closed, all transient file races, or forensic detection of the alternative compartment. Local clocks and enrollment metadata are not independently trusted. Managed runtime, cryptographic provider and operating-system copies of secrets cannot be guaranteed to be erased. The audit chain does not independently anchor its end or survive complete deletion of all audit state. There is no cloud synchronization, browser integration, master-password change, credential sharing or remote recovery.

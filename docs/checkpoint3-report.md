# Secure Password Manager

ICS0022 Secure Programming | Tallinn University of Technology

Checkpoint 3 report draft

Repository: https://github.com/Giomacs/Proyect---Password-Manager

## 1. Introduction

The project implements a Windows desktop password manager for local credential storage. Its purpose is to protect credentials at rest and restrict access to them through an authenticated session. The application is written in C# using .NET 10 and Windows Presentation Foundation (WPF). It does not use a server, network authentication, cloud storage or synchronization.

A credential consists of a service title, username, password, website and notes. A local profile has its own encrypted vault and master password. Optional alternative authentication opens an independent compartment containing synthetic credentials. The application supports adding, editing, deleting, searching and copying credentials. Passwords are not displayed in the credential list. Security takes priority over reducing the number of authentication or file-verification operations.

The threat model includes theft of an encrypted vault, malformed input, unauthorized record access, repeated incorrect passwords, external file modification, unintended retention of plaintext secrets, and disclosure through error messages or audit records. The project assumes the operating system and running application process are trustworthy. Malware with access to the same user account or process, privileged attackers, and physical coercion are outside the protection guarantees. These assumptions are important for interpreting the controls described below.

The near-final implementation covers sensitive memory handling, input validation, structured logging, secure error responses and authorization at the record-operation boundary. Security tests exercise both expected behavior and invalid inputs, following the distinction between specification-based and source-based testing in the Week 12 course material.

## 2. Implementation

### 2.1 Architecture and encryption

The solution contains three projects: `PasswordManager.App` for the WPF interface, `PasswordManager.Core` for the security and storage logic, and `PasswordManager.Core.Tests` for xUnit tests. `VaultSessionManager` is the production session boundary. It coordinates authentication, inactivity locking, operation authorization, integrity monitoring and security events. `VaultRepository` creates and opens an encrypted vault, while `UnlockedVault` carries out individual record operations through `VaultFileStore`.

A new vault has a random 256-bit encryption key. Argon2id derives a separate 256-bit key-encryption key from the master password using a random 16-byte salt, 64 MiB of memory, three iterations and one lane by default. The derived key wraps the vault key using AES-256-GCM. Credential records and the index are also encrypted with AES-256-GCM, using 12-byte nonces and 16-byte authentication tags. The authenticated index includes record identifiers and hashes of the corresponding encrypted records, allowing missing or substituted records to be detected. The password itself is not saved. These mechanisms use .NET cryptographic APIs and the Konscious Argon2 implementation rather than custom encryption algorithms.

### 2.2 Sensitive memory and clipboard

Password input uses `PasswordInput.Take`, which copies the WPF secure password into a pinned `SensitiveCharBuffer`, erases its owned native allocation and clears the control. Password operations accept spans instead of creating plaintext password strings in the production interface. The temporary buffers are disposed after use, including on exceptional paths. The Argon2 input buffer and derived key are cleared by their respective owners. `ProtectedVaultKey` uses Windows process-scoped memory protection for the idle key and supplies short-lived decrypted leases for cryptographic operations. Leases and owned key buffers are erased during disposal.

`UnlockedVault` no longer retains the encrypted vault document or decrypted index across operations. A copy request reads and verifies the current file, decrypts the requested record and passes a temporary secret buffer to the clipboard service. List rendering decrypts records briefly to validate and retrieve display metadata. The editing form does not preload the existing password; an empty edit field means that the password is retained. The interface necessarily retains visible non-password metadata until locking or switching profiles.

`PasswordClipboardGuard` publishes the selected password using Windows clipboard APIs and requests exclusion from clipboard history and synchronization. It keeps a temporary HMAC fingerprint and random verification key, rather than a persistent plaintext string. After ten seconds, or on locking or normal exit, it checks the current contents and attempts to clear them. Unrelated text is not cleared unless it is indistinguishable from the copied password. Temporary comparison buffers are erased. Clipboard access failures are retried; forced termination and third-party monitoring remain limitations.

### 2.3 Storage and integrity monitoring

The default storage directory is `%LOCALAPPDATA%\SecurePasswordManager`. Named profiles use restricted subdirectories under `profiles`. Vault data is written to `vault.spm`; the directory also contains an exclusive lock file, an enrollment marker and protected authentication state. The file store restricts ACLs to the current Windows user and SYSTEM and rejects reparse points along the storage path.

Before each record operation, the store checks the Windows owner identity, authentication-state fingerprint, file permissions and current vault fingerprint. It reads a fresh bounded snapshot and validates the serialized document. The selected encrypted index and record membership are verified before the operation proceeds. A read handle denies ordinary concurrent writes and deletion during the read. Mutations are written through immediately using a flushed temporary encrypted file and atomic replacement, followed by verification of the committed file. Authorized writes update the expected file fingerprint.

`FileSystemWatcher` requests verification after relevant file events. A separate five-second integrity check provides a fallback for missed notifications. Neither background check extends the inactivity period. If persistent changes, missing files or invalid integrity checks are detected, the session is locked and key access is revoked. The interface clears its displayed records and attempts clipboard cleanup. The enrollment marker prevents a missing vault from being treated as an ordinary first-time creation while enrollment evidence remains available.

### 2.4 Authentication and authorization

`AuthenticationStateStore` persists a bounded failed-attempt count, a UTC observation time and retry deadline in `vault.auth`. Windows current-user DPAPI protects the state, with context tied to the account and profile directory and a binding to the vault key-wrap metadata. An attempt is charged before the key derivation takes place. The counter resets only after successful authenticated decryption and index validation. The repository enforces the delay independently of the interface. An exclusive vault lock serializes cooperating instances.

The first two failures have no delay, followed by delays of 5, 15, 30, 60 and 120 seconds. At the eighth failure the delay is 300 seconds; it doubles thereafter up to 157,680,000 seconds (five 365-day years) at failure 28. Bounded arithmetic prevents overflow. Attempts made during an existing cooldown are rejected without another increment. This unusually high cap is a demonstration policy and creates a deliberate availability trade-off.

Each named profile has independent cryptographic keys, retry state and audit storage. Profile identifiers are validated and mapped to restricted directories. Credential operations require an active session and the corresponding record must be present in its authenticated index. The current Windows identity is checked by the store. Switching profiles is permitted while locked; the previous session and input fields are cleared. The default profile and command-line selection remain available.

An optional alternative password is independently salted and protects a different vault key. Both compartments reside in the same encrypted container but use separate indices and records. Six synthetic entries with random 24-character passwords are created during enrollment. Authentication evaluates both key wraps when an alternative is configured and retains only the selected key. Both passwords share the persistent retry state. The same interface is used after either successful authentication; record operations do not cross compartment boundaries. The configuration of an alternative for an existing vault requires the original master password.

### 2.5 Input validation and error handling

Core validation is applied independently of the interface. Titles are required and limited to 128 characters; usernames to 256, passwords to 4,096, websites to 2,048, notes to 16,384 and search input to 256. New master and alternative passwords require 12 to 1,024 characters. Passwords are preserved exactly rather than trimmed or normalized. Malformed Unicode, unsupported control characters and unsafe display formatting are rejected as appropriate for the field. New or edited websites must use HTTP(S) or a supported domain form without embedded credentials. Older validly encrypted website text remains readable for compatibility.

The encrypted container is limited to 8 MiB, with up to 1,024 records per compartment, bounded ciphertext lengths and JSON depth 16. Required fields, duplicate and unknown properties, canonical Base64, record identifiers and KDF parameter ranges are checked. Decrypted record fields are validated as well. Validation failure messages identify the field or operation without printing the rejected secret. `SecurityErrorPolicy` classifies expected errors; integrity and storage failures cause the production session to lock. Unexpected interface errors invoke emergency locking and shutdown rather than exposing stack traces to the user.

### 2.6 Structured audit events

`SecurityAuditLog` writes per-profile JSON Lines records with a sequence number, UTC timestamp, fixed event identifier, severity, outcome, previous MAC and current MAC. HMAC-SHA256 authenticates each retained entry and links it to its predecessor. The independent random audit key is protected by current-user DPAPI. Audit files use restricted storage and atomic writes. Rotation retains a bounded history: at 256 events the oldest half is discarded before adding another event; the file cannot exceed 256 KiB.

The event vocabulary includes authentication success and failure, throttling, record operations, secret access, manual and automatic locking, integrity errors and validation failures. It does not contain credential content, record identifiers, passwords, cryptographic keys, free-form exceptions or a real/decoy indicator. If audit verification or writing fails, the interface displays an audit warning. A logging failure does not invalidate a vault transaction that already committed, and it does not bypass authentication or authorization.

## 3. Security Analysis

### 3.1 Verification methodology and results

The test suite combines cryptographic round-trip tests, boundary cases, malformed-file tests, state transitions and negative authorization cases. The source review examined the password lifetime from input to encryption, record decryption to copying, disposal on exceptions, and the checks performed before every file operation. The final verification procedure also collects compiler and analyzer diagnostics, dependency advisory output, test results and measured line/branch coverage. These are complementary forms of evidence; neither a successful test suite nor a high coverage percentage proves the absence of vulnerabilities.

| Test area | Declared cases |
|---|---:|
| Argon2id, AES-GCM and key wrapping | 22 |
| Credential and full input validation, vault document validation | 76 |
| Encrypted storage, tampering and integrity monitoring | 42 |
| Session management, persistent authentication and profile discovery | 61 |
| Secure memory handling | 9 |
| Alternative authentication and decoy isolation | 16 |
| Security audit and error handling | 16 |
| Total | 242 |

The last explicit Windows test report before graphical profile integration recorded 236 passing cases, followed by correction of two xUnit analyzer warnings. The current reference source contains six more profile tests. The final clean build, execution of all 242 cases, coverage measurements, analyzer results and dependency audit remain to be recorded from the current Windows checkout. The verification script produces these records without inspecting personal vault files. The ten-second clipboard clearing behavior was confirmed in a Windows runtime test after a clean Release rebuild; the temporary diagnostics were removed afterward.

The automated memory tests examine whole-buffer zeroization, disposal after exceptions, protected key leases, exact password round trips and access denial when a vault is changed or deleted. Dynamic checks on disposable profiles cover file tampering, retry persistence, cross-profile isolation, decoy persistence, audit modification, and clipboard cleanup. Process-memory inspection with synthetic data may reveal unintended copies but cannot establish that all copies are erased. No real credential memory dump should be collected as report evidence.

### 3.2 Residual risk

| Threat or limitation | Control and residual risk |
|---|---|
| Stolen encrypted vault | Argon2id and authenticated encryption resist guessing and tampering; offline guessing remains possible. |
| File deletion and rollback | Active sessions check exact file identity and lock on persistent changes. AES-GCM cannot prevent deletion. Full rollback while closed and brief file-system races remain possible. |
| Retry-state manipulation | DPAPI and enrollment checks resist ordinary restart bypasses. Same-account control of enrollment/state files or forward clock changes can undermine the policy. The five-year cap can lock out the owner. |
| Secret lifetime | Owned buffers and idle keys are protected or erased; managed runtime, crypto provider, paging and clipboard copies are not fully controllable. |
| User and decoy isolation | Independent keys and authenticated membership prevent ordinary cross-vault access. Profiles share an OS account; the decoy compartment is detectable by forensic inspection. |
| Audit tampering | HMAC chains detect changes to retained records, but valid-prefix truncation, full rollback or deletion of both log and key cannot be reliably detected. |
| Availability and recovery | Matching profile backups are needed. Interrupted enrollment can require restoration; DPAPI metadata is tied to account and location. No remote recovery or master-password change is implemented. |

The program does not claim that files are impossible to modify or that passwords never exist in memory. Those guarantees would be inconsistent with local file ownership and the need to decrypt a password for use. The security objective is to minimize exposure, verify access and reject unsafe operations within the stated threat model.

## 4. Conclusion

The password manager implements an offline encrypted credential store with local profile isolation, persistent authentication delays, on-demand access to the vault, continuous integrity monitoring, bounded input validation and authenticated audit history. The optional alternative password opens a distinct encrypted compartment. Temporary owned secret buffers are cleared, and the clipboard is managed for a short period following an explicit copy request.

The implementation addresses the near-final checkpoint requirements at the application level. Final acceptance depends on recording the current Windows build, test and security-analysis results. The main residual risks concern the trust placed in the local operating system, recoverability after file loss, the deliberately severe lockout policy, and memory or audit evidence that cannot be controlled solely by the application.

Course materials consulted: ICS0022 Week 9, *Secure Error Handling*; Weeks 10–11, *Protecting Secret Information*; Week 12, *Secure Software Testing and Analysis*; Week 13, *Zero to DevSecOps: Security in a DevOps World*. Implementation details and test inventory are based on the project source and test files.

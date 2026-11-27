# Checkpoint 3 verification

## Evidence collection

Use Windows and the .NET 10 SDK. Close all instances before running the script from the repository root. Do not include an actual vault, audit key, real password or memory dump in the evidence. The script runs only build/test tooling and reads repository source; it does not open the application's local data directory. Package restore and vulnerability queries can contact configured NuGet sources. Test fixtures use synthetic data.

Run `powershell.exe -NoProfile -ExecutionPolicy Bypass -File ./scripts/Verify-Checkpoint3.ps1` in Git Bash. Results are stored under `TestResults/Checkpoint3-<timestamp>/`. Source comparison ignores line-ending and BOM differences. Differences from the reconstructed reference are not proof of defects; inspect local changes before drawing conclusions. Build failure stops the dependent test/analysis checks. An unsuccessful command is recorded rather than presented as a passing check. The package audit may return exit code zero even when advisories are reported, so inspect its output and any feed-access warnings.

| Evidence | Acceptance criterion |
|---|---|
| `02-build.txt` | Release build succeeds with zero warnings and errors |
| `03-tests.txt` and `checkpoint3.trx` | 242 expected cases, all passed, no skipped/failed tests |
| `coverage.cobertura.xml` (nested directory) | Record measured line/branch coverage; do not infer security from a percentage |
| `04-analyzers.txt` | No unresolved warning-level diagnostics; investigate any output |
| `05-dependencies.txt` | No reported known vulnerabilities and no failed advisory source; record any exceptions |
| `source-comparison.txt` | Review local source differences; report actual committed version |

The last explicit test count reported before graphical profile integration was 236 passing tests with the two xUnit2031 warnings corrected. Six additional cases bring the expected suite to 242. The final clean Windows run, coverage, analyzer results and dependency audit must be recorded before asserting they passed.

## Manual dynamic checks

Use a new disposable local profile and synthetic passwords only. Close the app and back up that profile before destructive tests. Launch the Release executable, not an old Debug build. Record actual observed results (pass/fail, date and commit); do not mark an unperformed test as passed.

| ID | Procedure | Expected result |
|---|---|---|
| M01 | Create default or named disposable profile; add, edit and delete records; restart | Valid changes persist; editing with a blank password preserves it |
| M02 | Try empty title, malformed URL, oversize password, and multiline notes | Invalid values rejected; permitted Unicode/notes retained |
| M03 | Copy synthetic password, wait 12 seconds, paste into empty Notepad | Nothing pasted; no password in Win+V |
| M04 | Copy password, then unrelated text; wait 12 seconds | Unrelated text retained |
| M05 | Copy password and lock; repeat with normal app exit | Current copied password cleared when clipboard available |
| M06 | Delete or rename only the disposable vault while unlocked; wait without interaction | Automatic lock; editor closes; no accidental creation screen |
| M07 | Append a space to a backed-up disposable vault while unlocked | Automatic lock; restore matching backup with app closed |
| M08 | Fail login three times; close/reopen during five-second delay; repeat at 15 or 30 seconds if needed | Delay persists; successful login after expiry resets counter |
| M09 | Create two profiles, add distinct entries, switch while locked | No cross-profile credentials; independent cooldowns |
| M10 | Create alternative password, modify decoy, restart and unlock using each password | Decoy persists; real records unchanged; same unlocked interface |
| M11 | Inspect audit log after authentication and CRUD | Fixed event codes and outcomes, no credential data or compartment labels |
| M12 | Modify one audit event in disposable profile while closed | Audit warning; no silent replacement of damaged log |
| M13 | Leave vault unlocked until inactivity timeout | Session locks, credential editor closes, display cleared |
| M14 | Inspect vault ACL with `icacls` | Windows account and SYSTEM have expected access; investigate extra entries |
| M15 | Switch profiles after entering a password or search term | Input and previous display cleared; no transfer of secret state |

## Memory checks and interpretation

`SecureMemoryTests` checks whole-buffer erasure, exception cleanup, the protected key lease, Unicode/password preservation, and refusal to access a missing/changed vault. `ProtectedVaultKey`, `SensitiveCharBuffer`, `PasswordInput`, `SensitiveRecordJson`, `UnlockedVault.UsePassword` and `PasswordClipboardGuard` are the corresponding review points. A source scan should confirm the production WPF path does not use `PasswordBox.Password` or the legacy plaintext `GetCredential` API.

Optional additional dynamic inspection: on a dedicated test Windows account or VM with only a disposable profile, use an approved debugger or memory profiler to inspect the process before authentication, immediately after copying a unique synthetic sentinel, after locking and after closing. The absence of that sentinel from a snapshot does not prove memory erasure. The presence of it is evidence to investigate, including runtime/OS copies. Do not collect memory from a process that has handled real credentials. Do not upload process dumps or add them to the repository. No dump is generated by the verification script.

## Review findings and residual risk

- On-demand vault reads and protected keys remove the full-session plaintext/ciphertext cache, but list rendering decrypts each record temporarily and the interface retains metadata. Managed and library copies, paging and clipboard memory remain outside deterministic zeroization guarantees.
- Authenticated record/index verification and exact file fingerprints reject persistent active-session changes. File notifications may coalesce or miss transient modifications; atomic replacement leaves a small race window. Deletion and complete rollback while closed cannot be eliminated by AES-GCM or ACLs.
- The current-user DPAPI retry state protects normal restart persistence. The enrollment marker is not a separate trusted anchor; an attacker with control of the same account and all files may roll back/downgrade enrollment or remove the state. Forward clock changes may shorten the cooldown; offline guessing is unaffected. The five-year cap deliberately creates a denial-of-service risk.
- Independent profiles and compartments restrict application-level access, but profiles share an OS account and forensic examination can identify the optional compartment. No coercion-resistance guarantee is made.
- Audit HMACs protect retained entries; valid-prefix truncation, rollback, loss of both key and log, and local timestamps remain limitations. Audit availability warnings do not override authorization or retrospectively invalidate a committed transaction.
- Existing master passwords are supported under the legacy validation policy. Legacy website metadata remains readable; changes must satisfy current URL validation. No silent password normalization is performed.

These are source-review findings, not claims that all vulnerabilities have been eliminated. Record actual Windows results in the report before final submission.

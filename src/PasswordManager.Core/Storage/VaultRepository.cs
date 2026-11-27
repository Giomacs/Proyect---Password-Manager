using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Validation;
using PasswordManager.Core.UserManagement;

namespace PasswordManager.Core.Storage;

/// <summary>
/// Entry point for creating or reopening one isolated local profile vault.
/// Migrates existing SPM1 vaults without changing the encrypted format.
/// </summary>
public sealed class VaultRepository
{
    private readonly VaultFileStore _store;
    private readonly AuthenticationStateStore _authentication;
    private bool _enrollmentSeen;

    public VaultRepository() : this(new VaultFileStore()) { }

    // Isolated test directory only, not available to the WPF application.
    internal VaultRepository(string testDirectory) : this(new VaultFileStore(testDirectory)) { }

    private VaultRepository(VaultFileStore store)
    {
        _store = store;
        _authentication = new AuthenticationStateStore(store);
        _enrollmentSeen = !store.CanCreate;
    }

    public bool VaultExists => _store.Exists;
    public bool CanCreateVault
    {
        get
        {
            if (!_store.CanCreate) _enrollmentSeen = true;
            return !_enrollmentSeen;
        }
    }
    internal string VaultDirectory => _store.Folder;

    public static VaultRepository ForProfile(string name)
    {
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SecurePasswordManager");
        return new VaultRepository(new VaultFileStore(LocalProfile.DirectoryFor(root, name)));
    }

    internal TimeSpan UnlockRetryAfter(DateTimeOffset now)
    {
        if (!VaultExists) return TimeSpan.Zero;
        return _authentication.Read().Remaining(now);
    }

    public UnlockedVault CreateNew(string masterPassword)
        => CreateNew(masterPassword.AsSpan());

    public UnlockedVault CreateNew(ReadOnlySpan<char> masterPassword)
        => CreateNewWithParameters(masterPassword, Argon2idKeyDerivation.CreateParameters());

    // Internal test-only path permits the least expensive policy-approved KDF settings.
    internal UnlockedVault CreateNewWithParameters(
        string masterPassword, VaultKdfParameters parameters)
        => CreateNewWithParameters(masterPassword.AsSpan(), parameters);

    internal UnlockedVault CreateNewWithParameters(
        ReadOnlySpan<char> masterPassword, VaultKdfParameters parameters)
    {
        if (!CredentialValidator.ValidateNewMasterPassword(masterPassword).IsValid)
            throw new ArgumentException("Invalid master password.", nameof(masterPassword));

        FileStream? heldLock = null;
        byte[] vaultKey = Array.Empty<byte>();
        try
        {
            heldLock = _store.AcquireLock();
            if (!CanCreateVault) throw new IOException("Vault already exists or requires recovery.");
            vaultKey = VaultKeyManager.GenerateVaultKey();
            Argon2idKeyDerivation.ValidateParameters(parameters);
            VaultEncryptedBlob wrapped = VaultKeyManager.WrapVaultKey(masterPassword, parameters, vaultKey);

            var index = new VaultIndexDocument();
            VaultEncryptedBlob encryptedIndex = UnlockedVault.EncryptIndex(vaultKey, index);
            var document = new VaultFileDocument
            {
                Magic = "SPM1",
                FormatVersion = 1,
                Kdf = parameters,
                WrappedVaultKey = wrapped,
                Index = encryptedIndex,
                Records = new List<VaultEncryptedRecord>()
            };

            VaultFileStamp stamp = _store.Write(document, createOnly: true);
            _enrollmentSeen = true;
            _store.EnsureEnrollment();
            using (var verified = _store.ReadSnapshot())
            {
                if (verified.Stamp.Sha256 != stamp.Sha256)
                    throw new InvalidDataException("Vault changed during authentication.");
                stamp = verified.Stamp;
            }
            string authFingerprint = _authentication.Write(AuthenticationState.Empty, AuthenticationStateStore.Binding(document));
            _store.EnablePersistentAuthentication();
            var opened = new UnlockedVault(_store, heldLock, vaultKey, stamp, _authentication, authFingerprint);
            heldLock = null;
            vaultKey = Array.Empty<byte>();
            return opened;
        }
        finally
        {
            heldLock?.Dispose();
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    public UnlockedVault Open(string masterPassword)
        => Open(masterPassword.AsSpan());

    public UnlockedVault Open(ReadOnlySpan<char> masterPassword)
        => Open(masterPassword, new StopwatchSessionClock());

    internal UnlockedVault Open(ReadOnlySpan<char> masterPassword, ISessionClock clock)
    {
        FileStream? heldLock = null;
        byte[] vaultKey = Array.Empty<byte>();
        try
        {
            // Serialize admission, charging, KDF and reset across processes.
            heldLock = _store.AcquireLock();
            VaultFileStamp stamp;
            byte[] binding;
            using (var snapshot = _store.ReadSnapshot(enrolled: false))
            {
                _enrollmentSeen = true;
                VaultFileDocument document = snapshot.Document;
                binding = AuthenticationStateStore.Binding(document);
                AuthenticationState state = _authentication.Read(binding);
                if (state.Remaining(clock.UtcNow) > TimeSpan.Zero)
                    throw new InvalidOperationException("Unlock is temporarily unavailable.");
                // Migrate old enrollment before the first charged attempt.
                // EnsureEnrollment is deferred until the read handle is closed below.
                stamp = snapshot.Stamp;
            }
            _store.EnsureEnrollment();
            AuthenticationState current = _authentication.Read(binding);
            DateTimeOffset attemptTime = clock.UtcNow;
            if (current.Remaining(attemptTime) > TimeSpan.Zero)
                throw new InvalidOperationException("Unlock is temporarily unavailable.");
            AuthenticationState charged = current.Charge(attemptTime);
            _authentication.Write(charged, binding);
            _store.EnablePersistentAuthentication();
            try
            {
                using var snapshot = _store.ReadSnapshot();
                if (!StringComparer.Ordinal.Equals(snapshot.Stamp.Sha256, stamp.Sha256))
                    throw new InvalidDataException("Vault changed during authentication.");
                if (!CredentialValidator.ValidateMasterPassword(masterPassword).IsValid)
                    throw new CryptographicException("Unable to unlock the vault.");
                VaultFileDocument document = snapshot.Document;
                vaultKey = VaultKeyManager.UnwrapVaultKey(masterPassword, document.Kdf!, document.WrappedVaultKey);
                VaultIndexDocument index = UnlockedVault.DecryptIndex(vaultKey, document.Index);
                UnlockedVault.VerifyIndex(index, document.Records!);
                stamp = snapshot.Stamp;
            }
            catch (CryptographicException)
            {
                // Start the full delay after failure. Precharge remains if interrupted.
                DateTimeOffset finished = clock.UtcNow;
                if (finished.UtcTicks >= charged.ObservedTicks)
                    _authentication.Write(AuthenticationState.At(charged.Failures, finished), binding);
                throw new CryptographicException("Unable to unlock the vault.");
            }
            // Reset only after authenticated decryption, index and file validation.
            using (var verified = _store.ReadSnapshot(stamp)) { }
            string authFingerprint = _authentication.Write(AuthenticationState.Empty, binding);
            var opened = new UnlockedVault(_store, heldLock, vaultKey, stamp, _authentication, authFingerprint);
            heldLock = null;
            vaultKey = Array.Empty<byte>();
            return opened;
        }
        finally
        {
            heldLock?.Dispose();
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }
}

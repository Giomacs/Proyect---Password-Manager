using PasswordManager.Core.Auditing;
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
    internal SecurityAuditLog Audit { get; }
    private bool _enrollmentSeen;

    public VaultRepository() : this(new VaultFileStore()) { }

    // Isolated test directory only, not available to the WPF application.
    internal VaultRepository(string testDirectory) : this(new VaultFileStore(testDirectory)) { }

    private VaultRepository(VaultFileStore store)
    {
        _store = store;
        _authentication = new AuthenticationStateStore(store);
        Audit = new SecurityAuditLog(store.Folder);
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

    public UnlockedVault CreateNew(ReadOnlySpan<char> masterPassword, ReadOnlySpan<char> alternativePassword)
    {
        try { DecoyVaultFactory.ValidatePasswords(masterPassword, alternativePassword); }
        catch (ArgumentException) { Audit.Record(SecurityEvent.ValidationFailure); throw; }
        return CreateNewWithParameters(masterPassword, Argon2idKeyDerivation.CreateParameters(), alternativePassword);
    }

    // Internal test-only path permits the least expensive policy-approved KDF settings.
    internal UnlockedVault CreateNewWithParameters(
        string masterPassword, VaultKdfParameters parameters)
        => CreateNewWithParameters(masterPassword.AsSpan(), parameters);

    internal UnlockedVault CreateNewWithParameters(
        ReadOnlySpan<char> masterPassword, VaultKdfParameters parameters, ReadOnlySpan<char> alternativePassword = default)
    {
        try
        {
            if (!alternativePassword.IsEmpty) DecoyVaultFactory.ValidatePasswords(masterPassword, alternativePassword);
            if (!CredentialValidator.ValidateNewMasterPassword(masterPassword).IsValid)
                throw new ArgumentException("Invalid master password.", nameof(masterPassword));
        }
        catch (ArgumentException) { Audit.Record(SecurityEvent.ValidationFailure); throw; }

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

            if (!alternativePassword.IsEmpty)
                document.Decoy = DecoyVaultFactory.Create(alternativePassword, parameters);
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
            Audit.Record(SecurityEvent.VaultCreated);
            return opened;
        }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            Audit.Record(SecurityErrorPolicy.Classify(ex));
            throw;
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
        => OpenCore(masterPassword, clock, default);

    internal UnlockedVault ConfigureAlternative(ReadOnlySpan<char> masterPassword, ReadOnlySpan<char> alternativePassword, ISessionClock clock)
    {
        try { DecoyVaultFactory.ValidatePasswords(masterPassword, alternativePassword); }
        catch (ArgumentException) { Audit.Record(SecurityEvent.ValidationFailure); throw; }
        return OpenCore(masterPassword, clock, alternativePassword);
    }

    private UnlockedVault OpenCore(ReadOnlySpan<char> masterPassword, ISessionClock clock, ReadOnlySpan<char> newAlternative)
    {
        FileStream? heldLock = null;
        byte[] vaultKey = Array.Empty<byte>();
        bool decoy = false;
        bool throttled = false;
        VaultFileDocument? configure = null;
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
                { throttled = true; throw new InvalidOperationException("Unlock is temporarily unavailable."); }
                // Migrate old enrollment before the first charged attempt.
                // EnsureEnrollment is deferred until the read handle is closed below.
                stamp = snapshot.Stamp;
            }
            _store.EnsureEnrollment();
            AuthenticationState current = _authentication.Read(binding);
            DateTimeOffset attemptTime = clock.UtcNow;
            if (current.Remaining(attemptTime) > TimeSpan.Zero)
            { throttled = true; throw new InvalidOperationException("Unlock is temporarily unavailable."); }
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
                vaultKey = AuthenticateCompartment(masterPassword, document, out decoy);
                VaultFileDocument selected = decoy ? document.Decoy! : document;
                VaultIndexDocument index = UnlockedVault.DecryptIndex(vaultKey, selected.Index);
                UnlockedVault.VerifyIndex(index, selected.Records!);
                stamp = snapshot.Stamp;
                if (!newAlternative.IsEmpty)
                {
                    // Only the primary master password can enroll an alternative, once.
                    if (decoy || document.Decoy is not null)
                        throw new CryptographicException("Unable to configure the vault.");
                    document.Decoy = DecoyVaultFactory.Create(newAlternative, document.Kdf!);
                    configure = document;
                }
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
            if (configure is not null)
            {
                // The old binding cannot authorize the newly configured container.
                // Interrupted enrollment fails closed; restore the matching backup.
                stamp = _store.Write(configure, createOnly: false, expected: stamp);
                binding = AuthenticationStateStore.Binding(configure);
            }
            string authFingerprint = _authentication.Write(AuthenticationState.Empty, binding);
            var opened = new UnlockedVault(_store, heldLock, vaultKey, stamp, _authentication, authFingerprint, decoy);
            heldLock = null;
            vaultKey = Array.Empty<byte>();
            Audit.Record(SecurityEvent.AuthSuccess);
            return opened;
        }
        catch (Exception ex)
        {
            CryptographicOperations.ZeroMemory(vaultKey);
            Audit.Record(throttled ? SecurityEvent.AuthThrottled : SecurityErrorPolicy.Classify(ex, authentication: true));
            throw;
        }
        finally
        {
            heldLock?.Dispose();
            CryptographicOperations.ZeroMemory(vaultKey);
        }
    }

    private static byte[] AuthenticateCompartment(ReadOnlySpan<char> password, VaultFileDocument document, out bool decoy)
    {
        decoy = false;
        byte[]? real = null, alternative = null;
        try
        {
            real = TryUnwrap(password, document);
            // Always evaluate both key wraps when an alternative is configured.
            if (document.Decoy is { } other) alternative = TryUnwrap(password, other);
            if ((real is null) == (alternative is null))
                throw new CryptographicException("Unable to unlock the vault.");
            if (real is not null) { byte[] selected = real; real = null; return selected; }
            decoy = true;
            byte[] selectedAlternative = alternative!;
            alternative = null;
            return selectedAlternative;
        }
        finally
        {
            if (real is not null) CryptographicOperations.ZeroMemory(real);
            if (alternative is not null) CryptographicOperations.ZeroMemory(alternative);
        }
    }

    private static byte[]? TryUnwrap(ReadOnlySpan<char> password, VaultFileDocument document)
    {
        try { return VaultKeyManager.UnwrapVaultKey(password, document.Kdf!, document.WrappedVaultKey); }
        catch (CryptographicException) { return null; }
    }
}

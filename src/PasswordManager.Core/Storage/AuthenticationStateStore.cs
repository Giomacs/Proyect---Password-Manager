using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.UserManagement;

namespace PasswordManager.Core.Storage;

internal readonly record struct AuthenticationState(int Failures, long ObservedTicks, long RetryTicks)
{
    internal static AuthenticationState Empty => new(0, 0, 0);
    internal TimeSpan Remaining(DateTimeOffset now)
    {
        long ticks = now.UtcTicks;
        return TimeSpan.FromTicks(Math.Max(0, Math.Max(ObservedTicks, RetryTicks) - ticks));
    }
    internal AuthenticationState Charge(DateTimeOffset now)
    {
        int next = Math.Min(AuthenticationDelay.MaximumFailures, Failures + 1);
        return At(next, now);
    }
    internal static AuthenticationState At(int failures, DateTimeOffset now)
    {
        long ticks = now.UtcTicks;
        long retry = Math.Min(DateTime.MaxValue.Ticks, ticks + AuthenticationDelay.ForFailures(failures).Ticks);
        return new(failures, ticks, retry);
    }
}

/// <summary>Bounded, DPAPI-protected authentication metadata. Writes require the vault lock.</summary>
internal sealed class AuthenticationStateStore
{
    internal const string FileName = "vault.auth";
    private readonly VaultFileStore _store;
    private readonly string _path;
    private readonly byte[] _entropy;

    internal AuthenticationStateStore(VaultFileStore store)
    {
        _store = store;
        _path = Path.Combine(store.Folder, FileName);
        // Profile-specific context prevents copying protected state between profiles.
        _entropy = SHA256.HashData(Encoding.UTF8.GetBytes("SPM-auth-v1\n" + store.Owner + "\n" + store.Folder.ToUpperInvariant()));
    }

    internal static byte[] Binding(VaultFileDocument doc)
    {
        // Preserve the exact old binding for vaults without an alternative password.
        byte[] bytes = doc.Decoy is null
            ? StrictVaultJson.Serialize(new { doc.Kdf, doc.WrappedVaultKey })
            : StrictVaultJson.Serialize(new { doc.Kdf, doc.WrappedVaultKey,
                Decoy = new { doc.Decoy.Kdf, doc.Decoy.WrappedVaultKey } });
        try { return SHA256.HashData(bytes); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    internal AuthenticationState Read(byte[]? binding = null)
    {
        _store.RequireOwner();
        int enrollment = _store.EnrollmentVersion();
        if (!_store.AuthStatePresent())
        {
            if (enrollment == 2) throw new InvalidDataException("Authentication state is missing.");
            return AuthenticationState.Empty; // legacy migration only
        }
        if (enrollment == 0) throw new InvalidDataException("Authentication enrollment is missing.");
        byte[] encrypted = ReadEncrypted();
        byte[]? plain = null;
        try
        {
            plain = UserDataProtection.Unprotect(encrypted, _entropy);
            if (plain.Length != 56 || !plain.AsSpan(0, 4).SequenceEqual("SPA1"u8))
                throw new InvalidDataException("Invalid authentication state.");
            int failures = BinaryPrimitives.ReadInt32LittleEndian(plain.AsSpan(4));
            long observed = BinaryPrimitives.ReadInt64LittleEndian(plain.AsSpan(8));
            long retry = BinaryPrimitives.ReadInt64LittleEndian(plain.AsSpan(16));
            if (failures < 0 || failures > AuthenticationDelay.MaximumFailures || observed < 0 || retry < observed ||
                retry > DateTime.MaxValue.Ticks || (failures == 0 && (observed != 0 || retry != 0)) ||
                (failures > 0 && (observed == 0 || retry - observed != Math.Min(DateTime.MaxValue.Ticks - observed, AuthenticationDelay.ForFailures(failures).Ticks))))
                throw new InvalidDataException("Invalid authentication state.");
            if (binding is not null && !CryptographicOperations.FixedTimeEquals(binding, plain.AsSpan(24, 32)))
                throw new CryptographicException("Unable to unlock the vault.");
            return new AuthenticationState(failures, observed, retry);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encrypted);
            if (plain is not null) CryptographicOperations.ZeroMemory(plain);
        }
    }

    internal string Write(AuthenticationState state, byte[] binding)
    {
        _store.RequireOwner();
        byte[] plain = new byte[56];
        byte[]? encrypted = null;
        try
        {
            "SPA1"u8.CopyTo(plain);
            BinaryPrimitives.WriteInt32LittleEndian(plain.AsSpan(4), state.Failures);
            BinaryPrimitives.WriteInt64LittleEndian(plain.AsSpan(8), state.ObservedTicks);
            BinaryPrimitives.WriteInt64LittleEndian(plain.AsSpan(16), state.RetryTicks);
            binding.CopyTo(plain, 24);
            encrypted = UserDataProtection.Protect(plain, _entropy);
            _store.WriteAuxiliaryFile(FileName, encrypted);
            return Convert.ToHexString(SHA256.HashData(encrypted));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plain);
            if (encrypted is not null) CryptographicOperations.ZeroMemory(encrypted);
        }
    }

    internal string Fingerprint()
    {
        int enrollment = _store.EnrollmentVersion();
        if (enrollment == 0) throw new FileNotFoundException("Authentication enrollment is missing.");
        if (enrollment != 2) throw new InvalidDataException("Authentication enrollment changed.");
        byte[] bytes = ReadEncrypted();
        try { return Convert.ToHexString(SHA256.HashData(bytes)); }
        finally { CryptographicOperations.ZeroMemory(bytes); }
    }

    private byte[] ReadEncrypted()
    {
        _store.VerifyAuxiliaryPath(_path);
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        VaultFilePermissions.VerifyFile(stream);
        if (stream.Length is < 1 or > 4096) throw new InvalidDataException("Invalid authentication state.");
        byte[] bytes = new byte[(int)stream.Length];
        stream.ReadExactly(bytes);
        if (stream.ReadByte() != -1) throw new InvalidDataException("Invalid authentication state.");
        return bytes;
    }
}

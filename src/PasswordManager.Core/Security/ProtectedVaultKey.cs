using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Security;

/// <summary>Windows process-scoped protection for an idle vault key.</summary>
internal sealed partial class ProtectedVaultKey : IDisposable
{
    private readonly byte[] _protected = GC.AllocateArray<byte>(ValidationLimits.VaultKeyBytes, pinned: true);
    private bool _disposed;

    // Takes ownership of the supplied raw key and erases it on all paths.
    internal ProtectedVaultKey(byte[] key)
    {
        try
        {
            if (key.Length != _protected.Length) throw new ArgumentException("Invalid key length.");
            key.CopyTo(_protected, 0);
            Transform(_protected, protect: true);
        }
        catch { CryptographicOperations.ZeroMemory(_protected); throw; }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    internal KeyLease Borrow()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        var lease = new KeyLease(_protected);
        return lease;
    }

    private static void Transform(byte[] data, bool protect)
    {
        if (!OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Vault memory protection requires Windows.");
        GCHandle handle = GCHandle.Alloc(data, GCHandleType.Pinned);
        try
        {
            bool ok = protect
                ? CryptProtectMemory(handle.AddrOfPinnedObject(), (uint)data.Length, 0)
                : CryptUnprotectMemory(handle.AddrOfPinnedObject(), (uint)data.Length, 0);
            if (!ok) throw new CryptographicException("Vault memory protection failed.");
        }
        finally { handle.Free(); }
    }

    internal sealed class KeyLease : IDisposable
    {
        private readonly byte[] _raw = GC.AllocateArray<byte>(ValidationLimits.VaultKeyBytes, pinned: true);
        private bool _disposed;

        internal KeyLease(byte[] encrypted)
        {
            try
            {
                encrypted.CopyTo(_raw, 0);
                Transform(_raw, protect: false);
            }
            catch { CryptographicOperations.ZeroMemory(_raw); throw; }
        }

        internal ReadOnlySpan<byte> Span
        {
            get { ObjectDisposedException.ThrowIf(_disposed, this); return _raw; }
        }

        public void Dispose() { Clear(); GC.SuppressFinalize(this); }
        private void Clear() { CryptographicOperations.ZeroMemory(_raw); _disposed = true; }
        ~KeyLease() { if (_raw is not null) Clear(); }
    }

    public void Dispose() { Clear(); GC.SuppressFinalize(this); }
    private void Clear() { CryptographicOperations.ZeroMemory(_protected); _disposed = true; }
    ~ProtectedVaultKey() { if (_protected is not null) Clear(); }

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectMemory(IntPtr data, uint length, uint flags);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectMemory(IntPtr data, uint length, uint flags);
}

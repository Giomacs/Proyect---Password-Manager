using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PasswordManager.Core.Validation;
using System.Windows.Threading;

namespace PasswordManager.App.Services;

/// <summary>Copies UTF-16 directly to Windows, with no managed password string.
/// Clears matching clipboard text using a per-copy keyed fingerprint.
/// The clipboard is read only into a bounded temporary buffer, never a string.</summary>
internal sealed partial class PasswordClipboardGuard : IDisposable
{
    private const uint UnicodeText = 13;
    private const uint MoveableZeroed = 0x0042; // GMEM_MOVEABLE | GMEM_ZEROINIT
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(10) };
    private static readonly TimeSpan CopyLifetime = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan RetryInterval = TimeSpan.FromMilliseconds(250);
    private byte[]? _fingerprintKey;
    private byte[]? _fingerprint;
    private int _passwordBytes;
    private bool _disposed;

    public PasswordClipboardGuard() => _timer.Tick += OnElapsed;

    public void CopyPassword(ReadOnlySpan<char> password, IntPtr owner)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (password.IsEmpty || password.Length > ValidationLimits.CredentialPasswordMaxChars ||
            password.Contains('\0') || owner == IntPtr.Zero)
            throw new ArgumentException("Invalid clipboard input.");

        uint exclusion = RegisterClipboardFormat("ExcludeClipboardContentFromMonitorProcessing");
        if (exclusion == 0) throw ClipboardError();

        // A random key is used for each copy. No unkeyed password hash or
        // plaintext password is retained. The fingerprint is local to this process.
        byte[]? key = RandomNumberGenerator.GetBytes(32);
        byte[]? fingerprint = null;
        try
        {
            fingerprint = HMACSHA256.HashData(key, MemoryMarshal.AsBytes(password));
            int passwordBytes = checked(password.Length * sizeof(char));
            if (!OpenClipboard(owner)) throw ClipboardError();
            bool emptied = false;
            try
            {
                if (!EmptyClipboard()) throw ClipboardError();
                emptied = true;
                ForgetOwnership();

                // Install cleanup state before publishing any sensitive content.
                _fingerprintKey = key;
                _fingerprint = fingerprint;
                _passwordBytes = passwordBytes;
                key = null;
                fingerprint = null;

                PublishBlock(exclusion, ReadOnlySpan<char>.Empty, 4);
                PublishBlock(UnicodeText, password, checked(passwordBytes + sizeof(char)));
                _timer.Interval = CopyLifetime;
                _timer.Start();
            }
            catch
            {
                if (emptied)
                {
                    if (EmptyClipboard()) ForgetOwnership();
                    else if (_fingerprint is not null) ScheduleRetry();
                }
                throw;
            }
            finally { CloseClipboard(); }
        }
        finally
        {
            if (key is not null) CryptographicOperations.ZeroMemory(key);
            if (fingerprint is not null) CryptographicOperations.ZeroMemory(fingerprint);
        }
    }

    private static void PublishBlock(uint format, ReadOnlySpan<char> text, int bytes)
    {
        IntPtr memory = GlobalAlloc(MoveableZeroed, (nuint)bytes);
        if (memory == IntPtr.Zero) throw ClipboardError();
        bool transferred = false;
        try
        {
            IntPtr address = GlobalLock(memory);
            if (address == IntPtr.Zero) throw ClipboardError();
            try
            {
                for (int i = 0; i < text.Length; i++)
                    Marshal.WriteInt16(address, i * sizeof(char), unchecked((short)text[i]));
                // GMEM_ZEROINIT supplies the terminating UTF-16 NUL.
            }
            finally { GlobalUnlock(memory); }
            if (SetClipboardData(format, memory) == IntPtr.Zero) throw ClipboardError();
            transferred = true; // Windows owns the handle now; never free or mutate it.
        }
        finally
        {
            if (!transferred)
            {
                IntPtr address = GlobalLock(memory);
                if (address != IntPtr.Zero)
                {
                    try { for (int i = 0; i < bytes; i++) Marshal.WriteByte(address, i, 0); }
                    finally { GlobalUnlock(memory); }
                }
                GlobalFree(memory);
            }
        }
    }

    public void ClearIfStillOwned()
    {
        _timer.Stop();
        if (_fingerprint is null) return;
        if (!TryClear()) ScheduleRetry();
    }

    // Match the actual active Unicode text instead of trusting an HWND,
    // custom marker or sequence number. Compare and clear under one lock.
    private bool TryClear()
    {
        if (_fingerprint is not byte[] expected || _fingerprintKey is not byte[] key)
            return true;
        if (!OpenClipboard(IntPtr.Zero)) return false;
        try
        {
            if (!IsClipboardFormatAvailable(UnicodeText))
            {
                ForgetOwnership();
                return true;
            }

            IntPtr memory = GetClipboardData(UnicodeText);
            if (memory == IntPtr.Zero) return false;
            nuint size = GlobalSize(memory);
            if (size == 0) return false;
            if (size < (nuint)(_passwordBytes + sizeof(char)))
            {
                ForgetOwnership();
                return true;
            }

            IntPtr address = GlobalLock(memory);
            if (address == IntPtr.Zero) return false;
            bool matches = false;
            try
            {
                // GlobalAlloc may round the allocation up. Check the actual
                // terminator rather than requiring an exact allocation size.
                if (Marshal.ReadInt16(address, _passwordBytes) == 0)
                {
                    byte[] temporary = GC.AllocateUninitializedArray<byte>(_passwordBytes, pinned: true);
                    byte[]? actual = null;
                    try
                    {
                        Marshal.Copy(address, temporary, 0, temporary.Length);
                        actual = HMACSHA256.HashData(key, temporary);
                        matches = CryptographicOperations.FixedTimeEquals(actual, expected);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(temporary);
                        if (actual is not null) CryptographicOperations.ZeroMemory(actual);
                    }
                }
            }
            finally { GlobalUnlock(memory); }

            // Never empty unrelated clipboard content. A failed clear is
            // retried later, and the text is checked again on each attempt.
            if (matches && !EmptyClipboard()) return false;
            ForgetOwnership();
            return true;
        }
        finally { CloseClipboard(); }
    }

    private void ScheduleRetry()
    {
        if (_disposed) return;
        _timer.Interval = RetryInterval;
        _timer.Start();
    }

    private void OnElapsed(object? sender, EventArgs e) => ClearIfStillOwned();
    private void ForgetOwnership()
    {
        _timer.Stop();
        if (_fingerprintKey is not null) CryptographicOperations.ZeroMemory(_fingerprintKey);
        if (_fingerprint is not null) CryptographicOperations.ZeroMemory(_fingerprint);
        _fingerprintKey = null;
        _fingerprint = null;
        _passwordBytes = 0;
    }
    private static ExternalException ClipboardError() => new("Clipboard operation failed.");
    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _timer.Stop();
        // On shutdown the dispatcher will stop, so make a bounded final attempt.
        for (int i = 0; i < 10 && _fingerprint is not null; i++)
        {
            if (TryClear()) break;
            if (i < 9) System.Threading.Thread.Sleep(20);
        }
        ForgetOwnership();
        _timer.Tick -= OnElapsed;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(IntPtr hwnd);
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();
    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();
    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial IntPtr SetClipboardData(uint format, IntPtr memory);
    [LibraryImport("user32.dll", EntryPoint = "RegisterClipboardFormatW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    private static partial uint RegisterClipboardFormat(string format);
    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial IntPtr GetClipboardData(uint format);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsClipboardFormatAvailable(uint format);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nuint GlobalSize(IntPtr memory);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalAlloc(uint flags, nuint bytes);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalLock(IntPtr memory);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(IntPtr memory);
    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial IntPtr GlobalFree(IntPtr memory);
}

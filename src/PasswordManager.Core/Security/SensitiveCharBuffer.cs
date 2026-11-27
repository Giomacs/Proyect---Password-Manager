using System.Runtime.InteropServices;
using System.Security.Cryptography;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Security;

/// <summary>Owned, pinned character storage. Do not retain a span after disposal.</summary>
public sealed class SensitiveCharBuffer : IDisposable
{
    private readonly char[] _buffer;
    private int _length;
    private bool _disposed;

    public SensitiveCharBuffer(int length)
    {
        if (length < 0 || length > ValidationLimits.RecordCiphertextMaxBytes)
            throw new ArgumentOutOfRangeException(nameof(length));
        _buffer = GC.AllocateArray<char>(length, pinned: true);
        _length = length;
    }

    public Span<char> Span
    {
        get
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            return _buffer.AsSpan(0, _length);
        }
    }

    internal void SetLength(int length)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (length < 0 || length > _buffer.Length)
            throw new ArgumentOutOfRangeException(nameof(length));
        _length = length;
    }

    public override string ToString() => "Sensitive character buffer";

    public void Dispose()
    {
        Clear();
        GC.SuppressFinalize(this);
    }

    private void Clear()
    {
        if (_disposed) return;
        CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(_buffer.AsSpan()));
        _length = 0;
        _disposed = true;
    }

    ~SensitiveCharBuffer() { if (_buffer is not null) Clear(); }
}

/// <summary>Synchronous use only; the secret is erased after the callback returns.</summary>
public delegate void SecretConsumer(ReadOnlySpan<char> secret);

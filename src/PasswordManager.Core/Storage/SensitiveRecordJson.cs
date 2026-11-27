using System.Buffers;
using System.Security.Cryptography;
using System.Text.Json;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Storage;

internal static class SensitiveRecordJson
{
    internal static VaultEncryptedRecord Encrypt(ReadOnlySpan<byte> key, Guid id,
        CredentialInput metadata, ReadOnlySpan<char> password)
    {
        using var buffer = new WipingWriter();
        using (var json = new Utf8JsonWriter(buffer))
        {
            json.WriteStartObject();
            json.WriteString("Title", metadata.Title);
            json.WriteString("Username", metadata.Username);
            json.WritePropertyName("Password");
            json.WriteStringValue(password);
            json.WriteString("Url", metadata.Url);
            json.WriteString("Notes", metadata.Notes);
            json.WriteEndObject();
            json.Flush();
        }
        return VaultAesGcm.EncryptRecord(key, id, buffer.Written);
    }

    // Utf8JsonWriter may use runtime-owned temporary buffers. This class
    // deterministically clears every backing buffer that it owns.
    private sealed class WipingWriter : IBufferWriter<byte>, IDisposable
    {
        private byte[] _data = GC.AllocateArray<byte>(1024, pinned: true);
        private int _written;
        private const int CapacityLimit = 2 * ValidationLimits.RecordCiphertextMaxBytes;
        internal ReadOnlySpan<byte> Written => _data.AsSpan(0, _written);
        public void Advance(int count)
        {
            if (count < 0 || count > _data.Length - _written)
                throw new ArgumentOutOfRangeException(nameof(count));
            _written += count;
        }
        public Memory<byte> GetMemory(int sizeHint = 0) { Ensure(sizeHint); return _data.AsMemory(_written); }
        public Span<byte> GetSpan(int sizeHint = 0) { Ensure(sizeHint); return _data.AsSpan(_written); }
        private void Ensure(int sizeHint)
        {
            if (sizeHint < 0) throw new ArgumentOutOfRangeException(nameof(sizeHint));
            int required = checked(_written + Math.Max(1, sizeHint));
            if (required > CapacityLimit) throw new ArgumentException("Credential exceeds its maximum size.");
            if (required <= _data.Length) return;
            byte[] replacement = GC.AllocateArray<byte>(Math.Min(CapacityLimit,
                Math.Max(required, _data.Length * 2)), pinned: true);
            _data.AsSpan(0, _written).CopyTo(replacement);
            CryptographicOperations.ZeroMemory(_data);
            _data = replacement;
        }
        public void Dispose() { CryptographicOperations.ZeroMemory(_data); _written = 0; }
    }
}

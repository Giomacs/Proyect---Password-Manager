using System.Text.Json;
using System.Text.Json.Serialization;
using PasswordManager.Core.Models;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Storage;

/// <summary>Strict parsing for the untrusted vault, index and record JSON.</summary>
internal static class StrictVaultJson
{
    private static readonly JsonSerializerOptions Options = new()
    {
        AllowDuplicateProperties = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        PropertyNameCaseInsensitive = false,
        MaxDepth = 16,
        WriteIndented = false
    };

    public static byte[] Serialize<T>(T value) => JsonSerializer.SerializeToUtf8Bytes(value, Options);

    public static T Deserialize<T>(ReadOnlySpan<byte> json) where T : class
    {
        long max = typeof(T) == typeof(VaultIndexDocument) ? ValidationLimits.IndexCiphertextMaxBytes :
            typeof(T) == typeof(CredentialInput) ? ValidationLimits.RecordCiphertextMaxBytes :
            ValidationLimits.VaultFileMaxBytes;
        if (json.IsEmpty || json.Length > max) throw new InvalidDataException("Invalid vault data.");
        try
        {
            if (typeof(T) == typeof(VaultFileDocument)) CheckArrayCount(json, "records"u8, allowDecoy: true);
            if (typeof(T) == typeof(VaultIndexDocument)) CheckArrayCount(json, "entries"u8);
            T? result = JsonSerializer.Deserialize<T>(json, Options);
            return result ?? throw new InvalidDataException("Invalid vault data.");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException)
        {
            // Do not expose offending property names, JSON fragments or values.
            throw new InvalidDataException("Invalid vault data.");
        }
    }

    private static void CheckArrayCount(ReadOnlySpan<byte> json, ReadOnlySpan<byte> arrayName, bool allowDecoy = false)
    {
        var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 16 });
        if (!reader.Read()) throw new InvalidDataException("Invalid vault data.");
        CheckObject(ref reader, arrayName, allowDecoy);
        if (reader.Read()) throw new InvalidDataException("Invalid vault data.");
    }

    private static void CheckObject(ref Utf8JsonReader reader, ReadOnlySpan<byte> arrayName, bool allowDecoy)
    {
        if (reader.TokenType != JsonTokenType.StartObject)
            throw new InvalidDataException("Invalid vault data.");
        bool found = false, foundDecoy = false;
        while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
        {
            if (reader.TokenType != JsonTokenType.PropertyName)
                throw new InvalidDataException("Invalid vault data.");
            bool matches = reader.ValueTextEquals(arrayName);
            bool isDecoy = reader.ValueTextEquals("decoy"u8);
            if (!reader.Read()) throw new InvalidDataException("Invalid vault data.");
            if (isDecoy)
            {
                if (!allowDecoy || foundDecoy) throw new InvalidDataException("Invalid vault data.");
                foundDecoy = true;
                CheckObject(ref reader, arrayName, allowDecoy: false);
                continue;
            }
            if (!matches) { reader.Skip(); continue; }
            if (found || reader.TokenType != JsonTokenType.StartArray)
                throw new InvalidDataException("Invalid vault data.");
            found = true;
            int count = 0;
            while (reader.Read() && reader.TokenType != JsonTokenType.EndArray)
            {
                if (++count > ValidationLimits.VaultMaxRecords || reader.TokenType != JsonTokenType.StartObject)
                    throw new InvalidDataException("Invalid vault data.");
                reader.Skip();
            }
            if (reader.TokenType != JsonTokenType.EndArray)
                throw new InvalidDataException("Invalid vault data.");
        }
        if (!found || reader.TokenType != JsonTokenType.EndObject)
            throw new InvalidDataException("Invalid vault data.");
    }
}

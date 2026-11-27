using System.Text.Json.Serialization;

namespace PasswordManager.Core.Models;

/// <summary>
/// Untrusted, encrypted version-1 vault file structure. The fields in this
/// document are metadata or encrypted bytes encoded as Base64. Plaintext
/// credentials must never be placed in these types.
/// </summary>
public sealed class VaultFileDocument
{
    [JsonRequired]
    [JsonPropertyName("magic")]
    public string? Magic { get; set; }

    [JsonRequired]
    [JsonPropertyName("formatVersion")]
    public int FormatVersion { get; set; }

    [JsonRequired]
    [JsonPropertyName("kdf")]
    public VaultKdfParameters? Kdf { get; set; }

    [JsonRequired]
    [JsonPropertyName("wrappedVaultKey")]
    public VaultEncryptedBlob? WrappedVaultKey { get; set; }

    [JsonRequired]
    [JsonPropertyName("index")]
    public VaultEncryptedBlob? Index { get; set; }

    [JsonRequired]
    [JsonPropertyName("records")]
    public List<VaultEncryptedRecord>? Records { get; set; }

    [JsonPropertyName("decoy")]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public VaultFileDocument? Decoy { get; set; }
}

public sealed class VaultKdfParameters
{
    [JsonRequired]
    [JsonPropertyName("salt")]
    public string? Salt { get; set; }

    [JsonRequired]
    [JsonPropertyName("memoryKiB")]
    public int MemoryKiB { get; set; }

    [JsonRequired]
    [JsonPropertyName("iterations")]
    public int Iterations { get; set; }

    [JsonRequired]
    [JsonPropertyName("parallelism")]
    public int Parallelism { get; set; }
}

public class VaultEncryptedBlob
{
    [JsonRequired]
    [JsonPropertyName("nonce")]
    public string? Nonce { get; set; }

    [JsonRequired]
    [JsonPropertyName("ciphertext")]
    public string? Ciphertext { get; set; }

    [JsonRequired]
    [JsonPropertyName("tag")]
    public string? Tag { get; set; }
}

public sealed class VaultEncryptedRecord : VaultEncryptedBlob
{
    [JsonRequired]
    [JsonPropertyName("id")]
    public string? Id { get; set; }
}

using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Storage;

internal static class DecoyVaultFactory
{
    internal static void ValidatePasswords(ReadOnlySpan<char> master, ReadOnlySpan<char> alternative)
    {
        if (!CredentialValidator.ValidateNewMasterPassword(alternative).IsValid || master.SequenceEqual(alternative))
            throw new ArgumentException("Choose a different valid alternative password.");
    }

    internal static VaultFileDocument Create(ReadOnlySpan<char> password, VaultKdfParameters primary)
    {
        // Match cost parameters while generating an independent random salt.
        var parameters = new VaultKdfParameters
        {
            Salt = Convert.ToBase64String(RandomNumberGenerator.GetBytes(16)),
            MemoryKiB = primary.MemoryKiB, Iterations = primary.Iterations, Parallelism = primary.Parallelism
        };
        byte[] key = VaultKeyManager.GenerateVaultKey();
        try
        {
            var records = new List<VaultEncryptedRecord>();
            var index = new VaultIndexDocument();
            foreach (var item in new (string Title, string Host)[]
            {
                ("Personal email", "mail"), ("Cloud storage", "drive"), ("Shopping", "shop"),
                ("Reading account", "books"), ("Photo library", "photos"), ("Travel account", "travel")
            })
            {
                var metadata = new CredentialInput { Title = item.Title, Username = "personal@sample.invalid",
                    Url = "https://" + item.Host + ".example.invalid", Notes = "" };
                using var secret = new SensitiveCharBuffer(24);
                const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%_-";
                for (int i = 0; i < secret.Span.Length; i++)
                    secret.Span[i] = alphabet[RandomNumberGenerator.GetInt32(alphabet.Length)];
                if (!CredentialValidator.Validate(metadata, secret.Span).IsValid)
                    throw new InvalidDataException("Invalid generated credential.");
                var record = SensitiveRecordJson.Encrypt(key, Guid.NewGuid(), metadata, secret.Span);
                records.Add(record);
                index.Entries!.Add(new VaultIndexEntry { Id = record.Id, Title = metadata.Title,
                    Username = metadata.Username, CiphertextSha256 = RecordIntegrity.Fingerprint(record) });
            }
            return new VaultFileDocument { Magic = "SPM1", FormatVersion = 1, Kdf = parameters,
                WrappedVaultKey = VaultKeyManager.WrapVaultKey(password, parameters, key),
                Index = UnlockedVault.EncryptIndex(key, index), Records = records };
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }
}

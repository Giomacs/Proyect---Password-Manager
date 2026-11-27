using System.Security.Cryptography;
using System.Text;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Tests;

public sealed class FullInputValidationTests
{
    private const string Master = "Synthetic-Master-Password-Validation";
    private const string Secret = "Synthetic-Record-Password";

    private static CredentialInput Input(string? url = null) => new()
    { Title = "Example", Username = "test-user", Password = Secret, Url = url, Notes = "Test note" };

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://example.invalid/login?a=b#anchor")]
    [InlineData("http://localhost:8080/")]
    [InlineData("example.invalid/login")]
    [InlineData("https://127.0.0.1:8080/")]
    [InlineData("https://[::1]:8080/")]
    public void ValidWebsiteReferencesAreNotModified(string? url)
    {
        CredentialInput input = Input(url);
        Assert.True(CredentialValidator.Validate(input).IsValid);
        Assert.Equal(url, input.Url);
    }

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("file:///C:/Windows")]
    [InlineData("data:text/html,test")]
    [InlineData("ftp://example.invalid")]
    [InlineData("//example.invalid")]
    [InlineData("https://user:pass@example.invalid")]
    [InlineData("https://@example.invalid")]
    [InlineData("https://example.invalid/a b")]
    [InlineData("https://example.invalid\\path")]
    [InlineData("https://")]
    [InlineData("not a website")]
    public void UnsafeOrMalformedWebsiteIsRejected(string url)
        => Assert.Contains(CredentialValidator.Validate(Input(url)).Issues,
            issue => issue.Field == "url");

    [Theory]
    [InlineData("title", 128)]
    [InlineData("username", 256)]
    [InlineData("notes", 16384)]
    [InlineData("password", 4096)]
    [InlineData("url", 2048)]
    public void FieldBoundariesAreEnforced(string field, int limit)
    {
        CredentialInput Build(int count) => new()
        {
            Title = field == "title" ? new string('t', count) : "Example",
            Username = field == "username" ? new string('u', count) : "user",
            Notes = field == "notes" ? new string('n', count) : null,
            Password = field == "password" ? new string('p', count) : Secret,
            Url = field == "url" ? "https://example.invalid/" + new string('a', count - "https://example.invalid/".Length) : null
        };
        Assert.True(CredentialValidator.Validate(Build(limit - 1)).IsValid);
        Assert.True(CredentialValidator.Validate(Build(limit)).IsValid);
        Assert.Contains(CredentialValidator.Validate(Build(limit + 1)).Issues,
            issue => issue.Field == field && issue.Code == "too_long");
    }

    [Fact]
    public void OptionalFieldsAndMultilineNotesAreAccepted()
    {
        Assert.True(CredentialValidator.Validate(new CredentialInput
        { Title = "Service", Password = "x", Notes = "Line one\r\nLine two\tvalue" }).IsValid);
    }

    [Fact]
    public void DisplayControlsAndMalformedUtf16AreRejectedInEveryField()
    {
        foreach (string value in new[] { "\u202ehidden", "\u2066hidden", "\0", "\uD800", "\uDC00" })
        {
            Assert.False(CredentialValidator.Validate(new CredentialInput { Title = "a" + value, Password = Secret }).IsValid);
            Assert.False(CredentialValidator.Validate(new CredentialInput { Title = "a", Username = value, Password = Secret }).IsValid);
            Assert.False(CredentialValidator.Validate(new CredentialInput { Title = "a", Url = value, Password = Secret }).IsValid);
            Assert.False(CredentialValidator.Validate(new CredentialInput { Title = "a", Notes = value, Password = Secret }).IsValid);
            Assert.False(CredentialValidator.ValidateSearch(value).IsValid);
        }
        Assert.False(CredentialValidator.Validate(new CredentialInput { Title = "a\u2028b", Password = Secret }).IsValid);
    }

    [Fact]
    public void SecretsPreserveUnicodeAndWhitespaceExactly()
    {
        const string password = "  e\u0301\U0001F510\u202e  ";
        Assert.True(CredentialValidator.Validate(Input(), password.AsSpan()).IsValid);
        Assert.True(CredentialValidator.ValidateNewMasterPassword(("prefix " + password).AsSpan()).IsValid);
        Assert.False(CredentialValidator.Validate(Input(), "abc\0def".AsSpan()).IsValid);
        Assert.False(CredentialValidator.Validate(Input(), "abc\uD800".AsSpan()).IsValid);
    }

    [Fact]
    public void NewMasterPasswordPolicyRejectsInvalidLengthsAndWhitespaceOnly()
    {
        foreach (int length in new[] { 0, 11, 1025 })
            Assert.False(CredentialValidator.ValidateNewMasterPassword(new string('m', length)).IsValid);
        foreach (int length in new[] { 12, 1024 })
            Assert.True(CredentialValidator.ValidateNewMasterPassword(new string('m', length)).IsValid);
        Assert.False(CredentialValidator.ValidateNewMasterPassword(new string(' ', 12)).IsValid);
        Assert.False(CredentialValidator.ValidateNewMasterPassword("abcdefghijkl\0").IsValid);
        // Existing v1 password derivation is not changed by the creation policy.
        Assert.True(CredentialValidator.ValidateMasterPassword(new string(' ', 12)).IsValid);
    }

    [Fact]
    public void SearchLengthIsBoundedAndEmptySearchIsAccepted()
    {
        Assert.True(CredentialValidator.ValidateSearch(null).IsValid);
        Assert.True(CredentialValidator.ValidateSearch("").IsValid);
        Assert.True(CredentialValidator.ValidateSearch(new string('s', 256)).IsValid);
        Assert.False(CredentialValidator.ValidateSearch(new string('s', 257)).IsValid);
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("{\"entries\":[]}")]
    [InlineData("{\"formatVersion\":1}")]
    [InlineData("{\"formatVersion\":1,\"entries\":null}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[],\"entries\":[]}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[],\"extra\":true}")]
    [InlineData("{\"formatVersion\":\"1\",\"entries\":[]}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[],}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[]}{}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[null]}")]
    [InlineData("{\"formatVersion\":1,\"entries\":[{}]}")]
    public void StrictIndexRejectsMissingDuplicateUnknownOrMalformedFields(string json)
        => Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(Encoding.UTF8.GetBytes(json)));

    [Fact]
    public void OversizedArraysAreRejectedBeforeDeserialization()
    {
        string array = string.Join(",", Enumerable.Repeat("{}", ValidationLimits.VaultMaxRecords + 1));
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(
            Encoding.UTF8.GetBytes("{\"formatVersion\":1,\"entries\":[" + array + "]}")));
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultFileDocument>(
            Encoding.UTF8.GetBytes("{\"records\":[" + array + "]}")));
    }

    [Fact]
    public void MalformedUtf8AndDeepJsonAreRejected()
    {
        byte[] prefix = "{\"formatVersion\":1,\"entries\":[],\""u8.ToArray();
        byte[] malformed = prefix.Concat(new byte[] { 0xff }).Concat("\":0}"u8.ToArray()).ToArray();
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(malformed));
        string deep = "{\"formatVersion\":1,\"entries\":[],\"x\":" + new string('[', 20) + "0" + new string(']', 20) + "}";
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(Encoding.UTF8.GetBytes(deep)));
    }

    [Fact]
    public void Base64MustBeCanonicalAtKdfAndCryptoBoundaries()
    {
        VaultKdfParameters parameters = Argon2idKeyDerivationTests.TestParameters();
        // Extra whitespace is not allowed, even if a decoder accepts it.
        parameters.Salt = parameters.Salt!.Insert(1, " ");
        Assert.Throws<ArgumentException>(() => Argon2idKeyDerivation.ValidateParameters(parameters));
        byte[] key = VaultKeyManager.GenerateVaultKey();
        try
        {
            VaultEncryptedBlob blob = VaultAesGcm.EncryptIndex(key, "synthetic"u8);
            blob.Tag = blob.Tag!.Insert(1, "\n");
            Assert.Throws<ArgumentException>(() => VaultAesGcm.DecryptIndex(key, blob));
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    [Fact]
    public void InvalidInputAndEmptyIdsAreRejectedWithoutChangingVault()
    {
        using var directory = new TestDirectory();
        var repo = new VaultRepository(directory.Path);
        using var vault = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters());
        Guid id = vault.AddCredential(Input());
        byte[] original = File.ReadAllBytes(directory.VaultFile);
        Assert.Throws<ArgumentException>(() => vault.AddCredential(Input("javascript:alert(1)")));
        Assert.Throws<ArgumentException>(() => vault.UpdateCredential(id, Input("file:///C:/")));
        Assert.Throws<ArgumentException>(() => vault.UpdateCredential(Guid.Empty, Input()));
        Assert.Throws<ArgumentException>(() => vault.DeleteCredential(Guid.Empty));
        Assert.Throws<ArgumentException>(() => vault.GetCredentialMetadata(Guid.Empty));
        Assert.Throws<ArgumentException>(() => vault.UsePassword(Guid.Empty, _ => { }));
        Assert.False(vault.DeleteCredential(Guid.NewGuid()));
        Assert.Equal(original, File.ReadAllBytes(directory.VaultFile));
        Assert.Equal(id, Assert.Single(vault.ListEntries()).Id);
    }

    // Create a valid encrypted v1 record and index with a deliberately chosen
    // plaintext payload, bypassing normal writers to exercise the read boundary.
    private static Guid SeedRawRecord(TestDirectory directory, string recordJson)
    {
        var repo = new VaultRepository(directory.Path);
        using (repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        VaultFileDocument doc = StrictVaultJson.Deserialize<VaultFileDocument>(File.ReadAllBytes(directory.VaultFile));
        byte[] key = VaultKeyManager.UnwrapVaultKey(Master, doc.Kdf!, doc.WrappedVaultKey);
        byte[] plaintext = Encoding.UTF8.GetBytes(recordJson);
        try
        {
            Guid id = Guid.NewGuid();
            VaultEncryptedRecord record = VaultAesGcm.EncryptRecord(key, id, plaintext);
            doc.Records!.Add(record);
            var index = new VaultIndexDocument();
            index.Entries!.Add(new VaultIndexEntry { Id = record.Id, Title = "Example", Username = "test-user",
                CiphertextSha256 = RecordIntegrity.Fingerprint(record) });
            doc.Index = UnlockedVault.EncryptIndex(key, index);
            File.WriteAllBytes(directory.VaultFile, StrictVaultJson.Serialize(doc));
            return id;
        }
        finally { CryptographicOperations.ZeroMemory(key); CryptographicOperations.ZeroMemory(plaintext); }
    }

    [Fact]
    public void LegacyWebsiteIsReadableAndCanBeRepairedWithoutChangingPassword()
    {
        using var directory = new TestDirectory();
        Guid id = SeedRawRecord(directory, "{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"Synthetic-Record-Password\",\"Url\":\"old free text\",\"Notes\":null}");
        var repo = new VaultRepository(directory.Path);
        using var vault = repo.Open(Master);
        Assert.Equal("old free text", Assert.Single(vault.ListEntries()).Url);
        Assert.Throws<ArgumentException>(() => vault.UpdateCredential(id, Input("old free text")));
        Assert.True(vault.UpdateCredential(id, Input("https://example.invalid"), ReadOnlySpan<char>.Empty, keepExistingPassword: true));
        vault.UsePassword(id, value => Assert.True(value.SequenceEqual(Secret.AsSpan())));
        Assert.Equal("https://example.invalid", vault.GetCredentialMetadata(id).Url);
    }

    [Theory]
    [InlineData("{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"\",\"Url\":null,\"Notes\":null}")]
    [InlineData("{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"a\\u0000b\",\"Url\":null,\"Notes\":null}")]
    [InlineData("{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"a\\uD800\",\"Url\":null,\"Notes\":null}")]
    [InlineData("{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"x\",\"Password\":\"y\",\"Url\":null,\"Notes\":null}")]
    [InlineData("{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"x\",\"Notes\":null}")]
    public void MalformedAuthenticatedRecordLocksSessionEvenWhenOnlyListing(string json)
    {
        using var directory = new TestDirectory();
        SeedRawRecord(directory, json);
        using var session = new VaultSessionManager(new VaultRepository(directory.Path), new StopwatchSessionClock(),
            TimeSpan.FromMinutes(5), startBackgroundTimer: false, watchFileChanges: false);
        session.Unlock(Master);
        Assert.Throws<InvalidDataException>(() => session.ListEntries());
        Assert.False(session.IsUnlocked);
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void DeterministicMalformedJsonCorpusIsRejectedWithoutUnexpectedExceptions()
    {
        byte[] valid = "{\"formatVersion\":1,\"entries\":[]}"u8.ToArray();
        Assert.Empty(StrictVaultJson.Deserialize<VaultIndexDocument>(valid).Entries!);
        for (int length = 0; length < valid.Length; length++)
        {
            byte[] truncated = valid[..length];
            Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(truncated));
        }
        var random = new Random(2026);
        for (int i = 0; i < 128; i++)
        {
            byte[] data = new byte[random.Next(1, 257)];
            random.NextBytes(data);
            data[0] = (byte)'!';
            Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultFileDocument>(data));
        }
    }

    [Fact]
    public void OuterVaultRequiresAllKnownFieldsAndRejectsUnknownFields()
    {
        const string valid = "{\"magic\":\"SPM1\",\"formatVersion\":1,\"kdf\":null,\"wrappedVaultKey\":null,\"index\":null,\"records\":[]}";
        // Syntactically complete, but null cryptographic metadata fails semantic validation.
        VaultFileDocument parsed = StrictVaultJson.Deserialize<VaultFileDocument>(Encoding.UTF8.GetBytes(valid));
        Assert.False(VaultDocumentValidator.Validate(parsed).IsValid);
        foreach (string malformed in new[]
        {
            valid.Replace("\"formatVersion\":1,", ""),
            valid.Replace("\"magic\":", "\"Magic\":"),
            valid.Replace("\"records\":[]", "\"records\":[],\"unknown\":0"),
            valid.Replace("\"records\":[]", "\"records\":[],\"records\":[]"),
            valid.Replace("\"records\":[]", "\"records\":null"),
            valid.Replace("\"kdf\":null", "\"kdf\":{}")
        })
            Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultFileDocument>(Encoding.UTF8.GetBytes(malformed)));
    }

    [Fact]
    public void DocumentValidatorRejectsNoncanonicalSalt()
    {
        var doc = new VaultFileDocument { Magic = "SPM1", FormatVersion = 1,
            Kdf = Argon2idKeyDerivationTests.TestParameters(), Records = new() };
        doc.Kdf.Salt = doc.Kdf.Salt!.Insert(1, " ");
        Assert.Contains(VaultDocumentValidator.Validate(doc).Issues,
            issue => issue.Field == "kdf.salt");
    }

    [Fact]
    public void ValidationErrorsNeverIncludeRejectedValues()
    {
        const string marker = "PRIVATE-TEST-MARKER";
        var result = CredentialValidator.Validate(new CredentialInput
        { Title = "title", Password = marker + "\0", Url = "javascript:" + marker });
        Assert.False(result.IsValid);
        Assert.All(result.Issues, issue => Assert.DoesNotContain(marker, issue.ToString()));
        var exception = Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultIndexDocument>(
            Encoding.UTF8.GetBytes("{\"formatVersion\":1,\"entries\":[],\"" + marker + "\":0}")));
        Assert.DoesNotContain(marker, exception.ToString());
    }

    [Fact]
    public void OversizedAuthenticatedPasswordIsRejected()
    {
        using var directory = new TestDirectory();
        string json = "{\"Title\":\"Example\",\"Username\":\"test-user\",\"Password\":\"" +
            new string('p', ValidationLimits.CredentialPasswordMaxChars + 1) + "\",\"Url\":null,\"Notes\":null}";
        Guid id = SeedRawRecord(directory, json);
        using var session = new VaultSessionManager(new VaultRepository(directory.Path), new StopwatchSessionClock(),
            TimeSpan.FromMinutes(5), startBackgroundTimer: false, watchFileChanges: false);
        session.Unlock(Master);
        bool called = false;
        Assert.Throws<InvalidDataException>(() => session.UsePassword(id, _ => called = true));
        Assert.False(called);
        Assert.False(session.IsUnlocked);
    }

    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SPM-Validation-" + Guid.NewGuid().ToString("N"));
        internal string VaultFile => System.IO.Path.Combine(Path, "vault.spm");
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true); }
    }
}

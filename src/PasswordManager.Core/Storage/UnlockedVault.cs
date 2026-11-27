using System.Security.Cryptography;
using System.Text.Json;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Storage;

/// <summary>
/// Authenticated vault with write-through operations. Only a protected key
/// and authenticated file identity are retained between operations.
/// </summary>
public sealed class UnlockedVault : IDisposable
{
    private readonly object _gate = new();
    private readonly VaultFileStore _store;
    private readonly FileStream _heldLock;
    private readonly ProtectedVaultKey _vaultKey;
    private VaultFileStamp _stamp;
    private readonly AuthenticationStateStore _authentication;
    private readonly string _authenticationFingerprint;
    private readonly bool _decoy;
    private bool _disposed;

    internal UnlockedVault(VaultFileStore store, FileStream heldLock,
        byte[] vaultKey, VaultFileStamp stamp, AuthenticationStateStore authentication, string authenticationFingerprint, bool decoy = false)
    {
        _decoy = decoy;
        _store = store;
        _heldLock = heldLock;
        _authentication = authentication;
        _authenticationFingerprint = authenticationFingerprint;
        if (!StringComparer.Ordinal.Equals(_authenticationFingerprint, authentication.Fingerprint()))
            throw new InvalidDataException("Authentication state changed.");
        _vaultKey = new ProtectedVaultKey(vaultKey);
        _stamp = stamp;
    }

    public bool HasUnsavedChanges
    {
        get { lock (_gate) { EnsureOpen(); return false; } }
    }

    /// <summary>
    /// Lists password-free display information. Website and notes are read from
    /// authenticated encrypted records, not added to plaintext vault metadata.
    /// The credential password is never converted into a managed string here.
    /// </summary>
    public IReadOnlyList<VaultEntrySummary> ListEntries()
    {
        lock (_gate)
        {
            EnsureOpen();
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            var result = new List<VaultEntrySummary>(index.Entries!.Count);
            foreach (VaultIndexEntry entry in index.Entries)
            {
                Guid id = Guid.ParseExact(entry.Id!, "D");
                VaultEncryptedRecord record = document.Records!
                    .Find(item => RecordIdIs(item, id))
                    ?? throw new InvalidDataException("Vault record is missing.");

                byte[] plaintext = DecryptRecord(record);
                try
                {
                    (string? url, string? notes) = ReadDisplayFields(plaintext, entry);
                    result.Add(new VaultEntrySummary(
                        id, entry.Title!, entry.Username, url, notes));
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(plaintext);
                }
            }
            return result;
        }
    }

    private static (string? Url, string? Notes) ReadDisplayFields(
        ReadOnlySpan<byte> json, VaultIndexEntry expected)
        => ParseRecord(json, expected, retainSecret: false, out _);

    // Strict record schema, including the password token. No password string
    // is created. Only the copy/edit path receives ownership of a buffer.
    private static (string? Url, string? Notes) ParseRecord(ReadOnlySpan<byte> json,
        VaultIndexEntry expected, bool retainSecret, out SensitiveCharBuffer? password)
    {
        password = null;
        SensitiveCharBuffer? secret = null;
        try
        {
            if (json.IsEmpty || json.Length > ValidationLimits.RecordCiphertextMaxBytes)
                throw new InvalidDataException("Invalid credential record.");
            var reader = new Utf8JsonReader(json, new JsonReaderOptions { MaxDepth = 16 });
            if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
                throw new InvalidDataException("Invalid credential record.");

            var seen = new HashSet<string>(StringComparer.Ordinal);
            string? title = null, username = null, url = null, notes = null;
            while (reader.Read() && reader.TokenType != JsonTokenType.EndObject)
            {
                if (reader.TokenType != JsonTokenType.PropertyName || reader.ValueSpan.Length > 48)
                    throw new InvalidDataException("Invalid credential record.");
                string propertyName = reader.GetString() ?? throw new InvalidDataException("Invalid credential record.");
                if (!seen.Add(propertyName) || !reader.Read())
                    throw new InvalidDataException("Invalid credential record.");
                switch (propertyName)
                {
                    case "Title": title = ReadOptionalText(ref reader, ValidationLimits.TitleMaxChars); break;
                    case "Username": username = ReadOptionalText(ref reader, ValidationLimits.UsernameMaxChars); break;
                    case "Url": url = ReadOptionalText(ref reader, ValidationLimits.UrlMaxChars); break;
                    case "Notes": notes = ReadOptionalText(ref reader, ValidationLimits.NotesMaxChars); break;
                    case "Password":
                        if (reader.TokenType != JsonTokenType.String || reader.ValueSpan.IsEmpty ||
                            reader.ValueSpan.Length > 6 * ValidationLimits.CredentialPasswordMaxChars)
                            throw new InvalidDataException("Invalid credential record.");
                        secret = new SensitiveCharBuffer(reader.ValueSpan.Length);
                        secret.SetLength(reader.CopyString(secret.Span));
                        break;
                    default: throw new InvalidDataException("Invalid credential record.");
                }
            }
            if (reader.TokenType != JsonTokenType.EndObject || reader.Read() || seen.Count != 5 || secret is null ||
                !StringComparer.Ordinal.Equals(title, expected.Title) ||
                !StringComparer.Ordinal.Equals(username ?? string.Empty, expected.Username) ||
                !CredentialValidator.ValidateStored(new CredentialInput
                {
                    Title = title, Username = username, Url = url, Notes = notes
                }, secret.Span).IsValid)
                throw new InvalidDataException("Invalid credential record.");

            if (retainSecret) { password = secret; secret = null; }
            return (url, notes);
        }
        catch (Exception ex) when (ex is JsonException or ArgumentException or InvalidOperationException)
        {
            throw new InvalidDataException("Invalid credential record.");
        }
        finally { secret?.Dispose(); }
    }

    private static string? ReadOptionalText(ref Utf8JsonReader reader, int maxChars)
    {
        if (reader.TokenType == JsonTokenType.Null) return null;
        if (reader.TokenType != JsonTokenType.String || reader.ValueSpan.Length > 6 * maxChars)
            throw new InvalidDataException("Invalid credential record.");
        string? value = reader.GetString();
        if (value is null || value.Length > maxChars) throw new InvalidDataException("Invalid credential record.");
        return value;
    }

    internal Guid AddCredential(CredentialInput input)
        => AddCredential(input, input.Password.AsSpan());

    public Guid AddCredential(CredentialInput input, ReadOnlySpan<char> password)
    {
        lock (_gate)
        {
            EnsureOpen();
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            ValidateInput(input, password);
            if (document.Records!.Count >= ValidationLimits.VaultMaxRecords)
                throw new InvalidOperationException("Vault record limit reached.");

            Guid id = Guid.NewGuid();
            VaultEncryptedRecord encrypted = EncryptCredential(id, input, password);
            document.Records.Add(encrypted);
            index.Entries!.Add(ToIndexEntry(encrypted, input));
            snapshot.Dispose(); // Replacement requires releasing the read handle.
            Commit(snapshot.Document, document, index);
            return id;
        }
    }

    internal bool UpdateCredential(Guid id, CredentialInput input)
        => UpdateCredential(id, input, input.Password.AsSpan(), keepExistingPassword: false);

    public bool UpdateCredential(Guid id, CredentialInput input, ReadOnlySpan<char> password,
        bool keepExistingPassword = false)
    {
        lock (_gate)
        {
            EnsureOpen();
            CredentialValidator.RequireRecordId(id);
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            if (keepExistingPassword && !password.IsEmpty)
                throw new ArgumentException("Conflicting password update.");
            ValidateInput(input, password, keepExistingPassword);
            int position = document.Records!.FindIndex(record => RecordIdIs(record, id));
            if (position < 0) return false;

            int idx = index.Entries!.FindIndex(entry => IndexIdIs(entry, id));
            if (idx < 0) throw new InvalidDataException("Vault index is inconsistent.");

            VaultEncryptedRecord encrypted;
            if (keepExistingPassword)
            {
                using SensitiveCharBuffer previous = ReadSecret(document.Records[position], index.Entries[idx]);
                encrypted = EncryptCredential(id, input, previous.Span);
            }
            else
            {
                encrypted = EncryptCredential(id, input, password);
            }
            document.Records[position] = encrypted;
            index.Entries[idx] = ToIndexEntry(encrypted, input);
            snapshot.Dispose(); // Replacement requires releasing the read handle.
            Commit(snapshot.Document, document, index);
            return true;
        }
    }

    public bool DeleteCredential(Guid id)
    {
        lock (_gate)
        {
            EnsureOpen();
            CredentialValidator.RequireRecordId(id);
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            int recordPos = document.Records!.FindIndex(record => RecordIdIs(record, id));
            if (recordPos < 0) return false;
            int indexPos = index.Entries!.FindIndex(entry => IndexIdIs(entry, id));
            if (indexPos < 0) throw new InvalidDataException("Vault index is inconsistent.");

            document.Records.RemoveAt(recordPos);
            index.Entries.RemoveAt(indexPos);
            snapshot.Dispose(); // Replacement requires releasing the read handle.
            Commit(snapshot.Document, document, index);
            return true;
        }
    }

    /// <summary>
    /// Legacy regression-test path for synthetic credentials only.
    /// Production callers use GetCredentialMetadata and UsePassword.
    /// </summary>
    internal CredentialInput GetCredential(Guid id)
    {
        lock (_gate)
        {
            EnsureOpen();
            CredentialValidator.RequireRecordId(id);
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            VaultEncryptedRecord? record = document.Records!.Find(r => RecordIdIs(r, id));
            VaultIndexEntry? expected = index.Entries!.Find(e => IndexIdIs(e, id));
            if (record is null || expected is null)
                throw new KeyNotFoundException("Credential entry not found.");

            byte[] plaintext = DecryptRecord(record);
            try
            {
                CredentialInput input = StrictVaultJson.Deserialize<CredentialInput>(plaintext);
                if (!CredentialValidator.ValidateStored(input, input.Password.AsSpan()).IsValid ||
                    !StringComparer.Ordinal.Equals(input.Title, expected.Title) ||
                    !StringComparer.Ordinal.Equals(input.Username ?? string.Empty, expected.Username))
                    throw new InvalidDataException("Vault record data is inconsistent.");
                return input;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }
    }

    /// <summary>Reads display/edit metadata without returning a password string.</summary>
    public CredentialInput GetCredentialMetadata(Guid id)
    {
        lock (_gate)
        {
            EnsureOpen();
            CredentialValidator.RequireRecordId(id);
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            VaultEncryptedRecord record = document.Records!.Find(r => RecordIdIs(r, id))
                ?? throw new KeyNotFoundException("Credential entry not found.");
            VaultIndexEntry expected = index.Entries!.Find(e => IndexIdIs(e, id))
                ?? throw new InvalidDataException("Vault record is missing.");
            byte[] plaintext = DecryptRecord(record);
            try
            {
                (string? url, string? notes) = ReadDisplayFields(plaintext, expected);
                return new CredentialInput { Title = expected.Title, Username = expected.Username,
                    Url = url, Notes = notes };
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
    }

    /// <summary>Uses the currently saved record, not a cached ciphertext copy.</summary>
    public void UsePassword(Guid id, SecretConsumer consumer)
    {
        ArgumentNullException.ThrowIfNull(consumer);
        lock (_gate)
        {
            EnsureOpen();
            CredentialValidator.RequireRecordId(id);
            using var snapshot = _store.ReadSnapshot(_stamp);
            VaultFileDocument document = SelectCompartment(snapshot.Document);
            VaultIndexDocument index = ReadVerifiedIndex(document);
            VaultEncryptedRecord record = document.Records!.Find(r => RecordIdIs(r, id))
                ?? throw new KeyNotFoundException("Credential entry not found.");
            VaultIndexEntry expected = index.Entries!.Find(e => IndexIdIs(e, id))
                ?? throw new InvalidDataException("Vault record is missing.");
            using SensitiveCharBuffer password = ReadSecret(record, expected);
            consumer(password.Span);
        }
    }

    private VaultIndexDocument ReadVerifiedIndex(VaultFileDocument document)
    {
        using var key = _vaultKey.Borrow();
        VaultIndexDocument index = DecryptIndex(key.Span, document.Index);
        VerifyIndex(index, document.Records!);
        return index;
    }

    internal void VerifyCurrentFile()
    {
        lock (_gate)
        {
            EnsureOpen();
            using var snapshot = _store.ReadSnapshot(_stamp);
            // Exact previously authenticated bytes, verified by the pinned digest.
        }
    }

    private SensitiveCharBuffer ReadSecret(VaultEncryptedRecord record, VaultIndexEntry expected)
    {
        byte[] plaintext = DecryptRecord(record);
        try
        {
            _ = ParseRecord(plaintext, expected, retainSecret: true, out SensitiveCharBuffer? secret);
            return secret ?? throw new InvalidDataException("Invalid credential record.");
        }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    // Kept for callers of the earlier API; writes now commit before returning.
    public void Save() => VerifyCurrentFile();

    private VaultFileDocument SelectCompartment(VaultFileDocument container)
        => _decoy ? container.Decoy ?? throw new InvalidDataException("Invalid vault data.") : container;

    private void Commit(VaultFileDocument container, VaultFileDocument document, VaultIndexDocument index)
    {
        VerifyIndex(index, document.Records!);
        using (var key = _vaultKey.Borrow())
            document.Index = EncryptIndex(key.Span, index);
        _stamp = _store.Write(container, createOnly: false, expected: _stamp);
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _vaultKey.Dispose();
            _heldLock.Dispose();
        }
        GC.SuppressFinalize(this);
    }

    internal static VaultEncryptedBlob EncryptIndex(ReadOnlySpan<byte> key, VaultIndexDocument index)
    {
        byte[] plaintext = StrictVaultJson.Serialize(index);
        try { return VaultAesGcm.EncryptIndex(key, plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    internal static VaultIndexDocument DecryptIndex(ReadOnlySpan<byte> key, VaultEncryptedBlob? encrypted)
    {
        byte[] plaintext = VaultAesGcm.DecryptIndex(key, encrypted);
        try { return StrictVaultJson.Deserialize<VaultIndexDocument>(plaintext); }
        finally { CryptographicOperations.ZeroMemory(plaintext); }
    }

    /// <summary>
    /// Requires exact agreement between the authenticated index and ALL stored
    /// records, including their encrypted bytes. Prevents undetected deletion,
    /// insertion and replacement of records in an otherwise valid vault.
    /// </summary>
    internal static void VerifyIndex(VaultIndexDocument index, List<VaultEncryptedRecord> records)
    {
        if (index.FormatVersion != 1 || index.Entries is null ||
            index.Entries.Count > ValidationLimits.VaultMaxRecords ||
            index.Entries.Count != records.Count)
            throw new InvalidDataException("Vault index is inconsistent.");

        var map = new Dictionary<Guid, VaultEncryptedRecord>();
        foreach (VaultEncryptedRecord record in records)
        {
            if (!Guid.TryParseExact(record.Id, "D", out Guid id) || id == Guid.Empty ||
                !map.TryAdd(id, record))
                throw new InvalidDataException("Vault records are inconsistent.");
        }

        var seen = new HashSet<Guid>();
        foreach (VaultIndexEntry entry in index.Entries)
        {
            if (entry is null ||
                !Guid.TryParseExact(entry.Id, "D", out Guid id) || id == Guid.Empty ||
                !StringComparer.Ordinal.Equals(entry.Id, id.ToString("D")) ||
                !seen.Add(id) || !map.TryGetValue(id, out VaultEncryptedRecord? record))
                throw new InvalidDataException("Vault index is inconsistent.");

            if (entry.Title is null || entry.Username is null ||
                !CredentialValidator.ValidateStored(new CredentialInput
                {
                    Title = entry.Title,
                    Username = entry.Username
                }, "x".AsSpan()).IsValid)
                throw new InvalidDataException("Invalid vault index entry.");

            string expected = RecordIntegrity.Fingerprint(record);
            if (entry.CiphertextSha256 is null ||
                !StringComparer.Ordinal.Equals(entry.CiphertextSha256, expected))
                throw new InvalidDataException("Vault record integrity verification failed.");
        }
    }

    private byte[] DecryptRecord(VaultEncryptedRecord record)
    {
        using var key = _vaultKey.Borrow();
        return VaultAesGcm.DecryptRecord(key.Span, record);
    }

    private VaultEncryptedRecord EncryptCredential(Guid id, CredentialInput input, ReadOnlySpan<char> password)
    {
        using var key = _vaultKey.Borrow();
        return SensitiveRecordJson.Encrypt(key.Span, id, input, password);
    }

    private static VaultIndexEntry ToIndexEntry(VaultEncryptedRecord record, CredentialInput input)
        => new()
        {
            Id = record.Id,
            Title = input.Title,
            Username = input.Username ?? string.Empty,
            CiphertextSha256 = RecordIntegrity.Fingerprint(record)
        };

    private static void ValidateInput(CredentialInput? input, ReadOnlySpan<char> password, bool allowEmpty = false)
    {
        if (!CredentialValidator.Validate(input, password, allowEmpty).IsValid)
            throw new ArgumentException("Invalid credential fields.", nameof(input));
    }

    private static bool RecordIdIs(VaultEncryptedRecord record, Guid id)
        => Guid.TryParseExact(record.Id, "D", out Guid found) && found == id;

    private static bool IndexIdIs(VaultIndexEntry entry, Guid id)
        => Guid.TryParseExact(entry.Id, "D", out Guid found) && found == id;

    private void EnsureOpen()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(UnlockedVault));
        _store.RequireOwner();
        if (!StringComparer.Ordinal.Equals(_authenticationFingerprint, _authentication.Fingerprint()))
            throw new InvalidDataException("Authentication state changed.");
    }
}

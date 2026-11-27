using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;

namespace PasswordManager.Core.Auditing;

/// <summary>Local bounded JSONL audit. A DPAPI-protected key authenticates a chain of retained events.
/// No user data, record IDs, authentication mode or free-form strings enter the log.</summary>
internal sealed class SecurityAuditLog
{
    internal const string LogFileName = "security.jsonl";
    internal const string KeyFileName = "audit.key";
    internal const int MaximumEntries = 256;
    internal const int MaximumBytes = 256 * 1024;
    private static readonly JsonSerializerOptions Json = new() { PropertyNamingPolicy = JsonNamingPolicy.CamelCase, MaxDepth = 4 };
    private static readonly UTF8Encoding Utf8 = new(false, true);
    private static readonly string InitialMac = new('0', 64);
    private readonly VaultFileStore _store;
    private readonly string _log, _key;
    private readonly byte[] _entropy;
    private readonly object _gate = new();
    private readonly int _limit;
    private bool _failed;

    internal SecurityAuditLog(string vaultDirectory, int limit = MaximumEntries)
    {
        if (limit is < 4 or > MaximumEntries) throw new ArgumentOutOfRangeException(nameof(limit));
        _limit = limit;
        _store = new VaultFileStore(Path.Combine(vaultDirectory, "audit"));
        _log = Path.Combine(_store.Folder, LogFileName);
        _key = Path.Combine(_store.Folder, KeyFileName);
        _entropy = SHA256.HashData(Utf8.GetBytes("SPM-audit-v1\n" + _store.Owner + "\n" + _store.Folder.ToUpperInvariant()));
    }

    // Sticky until restart: a missed event must not be hidden by a later successful write.
    internal bool Healthy => !Volatile.Read(ref _failed);

    internal void Record(SecurityEvent code)
    {
        lock (_gate)
        {
            try
            {
                _store.RequireOwner();
                // Separate lock from vault.lock in the parent directory; never acquire the vault lock here.
                if (Directory.Exists(_store.Folder)) VaultFilePermissions.VerifyDirectory(_store.Folder);
                using var held = _store.AcquireLock();
                bool hasKey = Present(_key), hasLog = Present(_log);
                if (hasKey != hasLog) throw new InvalidDataException("Audit files incomplete.");
                byte[] key = hasKey ? LoadKey() : RandomNumberGenerator.GetBytes(32);
                try
                {
                    var entries = hasLog ? LoadEntries(key) : new List<Entry>();
                    Entry? last = entries.Count == 0 ? null : entries[^1];
                    if (entries.Count >= _limit) entries.RemoveRange(0, entries.Count - _limit / 2);
                    var (name, severity, outcome) = Describe(code);
                    var entry = new Entry(checked((last?.Sequence ?? 0) + 1),
                        DateTimeOffset.UtcNow.ToString("O", CultureInfo.InvariantCulture), name, severity, outcome,
                        last?.Mac ?? InitialMac, "");
                    entry = entry with { Mac = ComputeMac(key, entry) };
                    entries.Add(entry);
                    byte[] data = Utf8.GetBytes(string.Join("\n", entries.Select(Encode)) + "\n");
                    if (data.Length > MaximumBytes) throw new InvalidDataException("Audit exceeds size limit.");
                    if (!hasKey)
                    {
                        byte[] protectedKey = UserDataProtection.Protect(key, _entropy);
                        try { WriteAtomic(_key, protectedKey, false); }
                        finally { CryptographicOperations.ZeroMemory(protectedKey); }
                    }
                    WriteAtomic(_log, data, hasLog);
                }
                finally { CryptographicOperations.ZeroMemory(key); }
            }
            catch (Exception)
            {
                // Audit availability is separate from transaction success. Never throw an audit
                // exception after a committed vault mutation or bypass an authorization decision.
                Volatile.Write(ref _failed, true);
            }
        }
    }

    internal IReadOnlyList<Entry> ReadVerified()
    {
        lock (_gate)
        {
            VaultFilePermissions.VerifyDirectory(_store.Folder);
            using var held = _store.AcquireLock();
            byte[] key = LoadKey();
            try { return LoadEntries(key); }
            finally { CryptographicOperations.ZeroMemory(key); }
        }
    }

    private bool Present(string path)
    {
        _store.VerifyAuxiliaryPath(path);
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private byte[] LoadKey()
    {
        byte[] encrypted = ReadBounded(_key, 4096);
        try
        {
            byte[] key = UserDataProtection.Unprotect(encrypted, _entropy);
            if (key.Length == 32) return key;
            CryptographicOperations.ZeroMemory(key);
            throw new InvalidDataException("Invalid audit key.");
        }
        finally { CryptographicOperations.ZeroMemory(encrypted); }
    }

    private byte[] ReadBounded(string path, int maximum)
    {
        _store.VerifyAuxiliaryPath(path);
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        VaultFilePermissions.VerifyFile(stream);
        if (stream.Length < 1 || stream.Length > maximum) throw new InvalidDataException("Invalid audit size.");
        byte[] data = new byte[(int)stream.Length];
        stream.ReadExactly(data);
        if (stream.ReadByte() != -1) throw new InvalidDataException("Audit changed during read.");
        return data;
    }

    private List<Entry> LoadEntries(byte[] key)
    {
        string text = Utf8.GetString(ReadBounded(_log, MaximumBytes));
        string[] lines = text.Split('\n');
        if (lines.Length < 2 || lines.Length > _limit + 1 || lines[^1] != "")
            throw new InvalidDataException("Invalid audit structure.");
        var entries = new List<Entry>(lines.Length - 1);
        Entry? prior = null;
        for (int i = 0; i < lines.Length - 1; i++)
        {
            string line = lines[i];
            if (line.Length is < 1 or > 1024) throw new InvalidDataException("Invalid audit entry.");
            Entry entry = JsonSerializer.Deserialize<Entry>(line, Json) ?? throw new InvalidDataException("Invalid audit entry.");
            if (!StringComparer.Ordinal.Equals(line, Encode(entry)) || entry.Sequence < 1 ||
                !IsHex(entry.Mac) || !IsHex(entry.PreviousMac) ||
                !DateTimeOffset.TryParseExact(entry.Timestamp, "O", CultureInfo.InvariantCulture, DateTimeStyles.None, out _) ||
                (entry.Sequence == 1 && entry.PreviousMac != InitialMac) ||
                (prior is not null && (prior.Sequence == long.MaxValue || entry.Sequence != prior.Sequence + 1 || entry.PreviousMac != prior.Mac)) ||
                !CryptographicOperations.FixedTimeEquals(Convert.FromHexString(entry.Mac), Convert.FromHexString(ComputeMac(key, entry))))
                throw new InvalidDataException("Audit authentication failed.");
            entries.Add(entry);
            prior = entry;
        }
        return entries;
    }

    private static bool IsHex(string? value) => value is { Length: 64 } && value.All(c => c is >= '0' and <= '9' or >= 'A' and <= 'F');
    private static string Encode(Entry entry) => JsonSerializer.Serialize(entry, Json);
    private static string ComputeMac(byte[] key, Entry entry) => Convert.ToHexString(
        HMACSHA256.HashData(key, JsonSerializer.SerializeToUtf8Bytes(entry with { Mac = "" }, Json)));

    private void WriteAtomic(string path, byte[] bytes, bool replace)
    {
        _store.VerifyAuxiliaryPath(path);
        string temp = Path.Combine(_store.Folder, ".audit-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) + ".tmp");
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            VaultFilePermissions.HardenFile(temp);
            _store.VerifyAuxiliaryPath(path);
            if (replace) File.Replace(temp, path, null); else File.Move(temp, path);
            VaultFilePermissions.VerifyFile(path);
        }
        finally
        {
            try { File.Delete(temp); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    internal sealed record Entry(long Sequence, string Timestamp, string Event, string Severity,
        string Outcome, string PreviousMac, string Mac);

    private static (string Name, string Severity, string Outcome) Describe(SecurityEvent code) => code switch
    {
        SecurityEvent.SessionStarted => ("SESSION_STARTED", "Information", "Success"),
        SecurityEvent.VaultCreated => ("VAULT_CREATED", "Information", "Success"),
        SecurityEvent.AuthSuccess => ("AUTH_SUCCESS", "Information", "Success"),
        SecurityEvent.AuthFailure => ("AUTH_FAILURE", "Warning", "Denied"),
        SecurityEvent.AuthThrottled => ("AUTH_THROTTLED", "Warning", "Denied"),
        SecurityEvent.VaultLocked => ("VAULT_LOCKED", "Information", "Success"),
        SecurityEvent.AutoLock => ("AUTO_LOCK", "Information", "Success"),
        SecurityEvent.SessionClosed => ("SESSION_CLOSED", "Information", "Success"),
        SecurityEvent.IntegrityFailure => ("INTEGRITY_FAILURE", "Error", "Denied"),
        SecurityEvent.StorageFailure => ("STORAGE_FAILURE", "Error", "Failed"),
        SecurityEvent.ValidationFailure => ("VALIDATION_FAILURE", "Warning", "Denied"),
        SecurityEvent.AccessDenied => ("ACCESS_DENIED", "Warning", "Denied"),
        SecurityEvent.RecordsListed => ("RECORDS_LISTED", "Information", "Success"),
        SecurityEvent.RecordCreated => ("RECORD_CREATED", "Information", "Success"),
        SecurityEvent.RecordUpdated => ("RECORD_UPDATED", "Information", "Success"),
        SecurityEvent.RecordDeleted => ("RECORD_DELETED", "Information", "Success"),
        SecurityEvent.MetadataAccessed => ("METADATA_ACCESSED", "Information", "Success"),
        SecurityEvent.SecretAccessed => ("SECRET_ACCESSED", "Information", "Success"),
        SecurityEvent.OperationFailure => ("OPERATION_FAILURE", "Error", "Failed"),
        SecurityEvent.CleanupFailure => ("CLEANUP_FAILURE", "Error", "Failed"),
        _ => throw new ArgumentOutOfRangeException(nameof(code))
    };
}

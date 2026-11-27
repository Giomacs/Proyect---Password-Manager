using System.Security.Cryptography;
using System.Text.Json;
using PasswordManager.Core.Auditing;
using PasswordManager.Core.Models;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using Xunit;

namespace PasswordManager.Core.Tests;

public sealed class SecurityAuditTests
{
    private const string Master = "Synthetic audit master password";
    private const string Alternative = "Synthetic audit alternative password";
    private const string Secret = "Synthetic audit record password";
    private const string Title = "Sensitive audit test title";
    private static CredentialInput Example => new() { Title = Title, Username = "audit-user", Url = "https://example.invalid", Notes = "Sensitive test notes", Password = Secret };

    [Fact]
    public void StructuredEventsExcludeAllCredentialFieldsAndIdentifiers()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        Guid id;
        using (var session = Session(repo, new Clock()))
        {
            session.Unlock(Master);
            id = session.AddCredential(Example);
            session.ListEntries();
            session.GetCredentialMetadata(id);
            session.UsePassword(id, p => Assert.True(p.SequenceEqual(Secret.AsSpan())));
            Assert.True(session.UpdateCredential(id, Example));
            Assert.True(session.DeleteCredential(id));
            session.Lock();
            Assert.True(session.AuditHealthy);
        }
        string text = File.ReadAllText(dir.Log);
        foreach (string value in new[] { Master, Secret, Title, "audit-user", "https://example.invalid", "Sensitive test notes", id.ToString() })
            Assert.DoesNotContain(value, text);
        var entries = repo.Audit.ReadVerified();
        foreach (string code in new[] { "VAULT_CREATED", "AUTH_SUCCESS", "RECORD_CREATED", "RECORDS_LISTED", "METADATA_ACCESSED", "SECRET_ACCESSED", "RECORD_UPDATED", "RECORD_DELETED", "VAULT_LOCKED", "SESSION_CLOSED" })
            Assert.Contains(entries, e => e.Event == code);
        foreach (string line in File.ReadAllLines(dir.Log))
        {
            using var doc = JsonDocument.Parse(line);
            Assert.Equal(7, doc.RootElement.EnumerateObject().Count());
            Assert.Equal(64, doc.RootElement.GetProperty("mac").GetString()!.Length);
        }
    }

    [Fact]
    public void BothAuthenticationModesHaveIdenticalEventVocabulary()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master.AsSpan(), Argon2idKeyDerivationTests.TestParameters(), Alternative.AsSpan())) { }
        using var session = Session(repo, new Clock());
        session.Unlock(Master);
        session.Lock();
        session.Unlock(Alternative);
        session.Lock();
        var entries = repo.Audit.ReadVerified();
        var successes = entries.Where(e => e.Event == "AUTH_SUCCESS").ToArray();
        Assert.Equal(2, successes.Length);
        Assert.Equal(successes[0].Outcome, successes[1].Outcome);
        Assert.Equal(successes[0].Severity, successes[1].Severity);
        string text = File.ReadAllText(dir.Log);
        Assert.DoesNotContain(Alternative, text);
        Assert.DoesNotContain("duress", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("decoy", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void FailedAndThrottledAttemptsAreDistinguishedWithoutPasswordText()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        using var session = Session(repo, new Clock());
        for (int i = 0; i < 3; i++) Assert.Throws<CryptographicException>(() => session.Unlock("wrong"));
        Assert.Throws<InvalidOperationException>(() => session.Unlock(Master));
        var entries = repo.Audit.ReadVerified();
        Assert.Equal(3, entries.Count(e => e.Event == "AUTH_FAILURE"));
        // Assert.Single(entries.Where(e => e.Event == "AUTH_THROTTLED"));
        Assert.Single(entries, e => e.Event == "AUTH_THROTTLED");
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void LockedUnknownAndInvalidOperationsDoNotLogSuccess()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        using var session = Session(repo, new Clock());
        Assert.Throws<InvalidOperationException>(() => session.ListEntries());
        session.Unlock(Master);
        Assert.Throws<KeyNotFoundException>(() => session.UsePassword(Guid.NewGuid(), _ => { }));
        Assert.False(session.DeleteCredential(Guid.NewGuid()));
        Assert.Throws<ArgumentException>(() => session.AddCredential(new CredentialInput { Title = "", Password = Secret }));
        var entries = repo.Audit.ReadVerified();
        Assert.Equal(3, entries.Count(e => e.Event == "ACCESS_DENIED"));
        Assert.Contains(entries, e => e.Event == "VALIDATION_FAILURE");
        Assert.DoesNotContain(entries, e => e.Event is "RECORD_CREATED" or "RECORD_DELETED" or "SECRET_ACCESSED");
        Assert.True(session.IsUnlocked);
    }

    [Fact]
    public void AutoLockAndIntegrityLockAreRecorded()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        var clock = new Clock();
        using var session = Session(repo, clock);
        session.Unlock(Master);
        clock.Advance(TimeSpan.FromMinutes(5));
        Assert.False(session.IsUnlocked);
        session.Unlock(Master);
        File.Delete(Path.Combine(dir.Path, "vault.spm"));
        Assert.NotNull(Record.Exception(() => session.ListEntries()));
        Assert.False(session.IsUnlocked);
        var entries = repo.Audit.ReadVerified();
        Assert.Contains(entries, e => e.Event == "AUTO_LOCK");
        Assert.Contains(entries, e => e.Event == "INTEGRITY_FAILURE");
    }

    [Fact]
    public void RotationRetainsRecentAuthenticatedEntriesAndSequence()
    {
        using var dir = new TestDirectory();
        var log = new SecurityAuditLog(dir.Path, limit: 8);
        for (int i = 0; i < 12; i++) log.Record(SecurityEvent.ValidationFailure);
        Assert.True(log.Healthy);
        var entries = log.ReadVerified();
        Assert.InRange(entries.Count, 5, 8);
        Assert.Equal(12L, entries[^1].Sequence);
        Assert.True(entries[0].Sequence > 1);
        Assert.True(new FileInfo(dir.Log).Length <= SecurityAuditLog.MaximumBytes);
        for (int i = 1; i < entries.Count; i++) Assert.Equal(entries[i - 1].Mac, entries[i].PreviousMac);
    }

    [Theory]
    [InlineData("edit")]
    [InlineData("remove-middle")]
    [InlineData("reorder")]
    [InlineData("delete-log")]
    [InlineData("delete-key")]
    [InlineData("oversize")]
    public void TamperingStopsAuditWritesAndReportsUnhealthy(string mode)
    {
        using var dir = new TestDirectory();
        var log = new SecurityAuditLog(dir.Path);
        for (int i = 0; i < 4; i++) log.Record(SecurityEvent.ValidationFailure);
        Assert.True(log.Healthy);
        string[] lines = File.ReadAllLines(dir.Log);
        switch (mode)
        {
            case "edit": File.WriteAllText(dir.Log, string.Join("\n", lines).Replace("VALIDATION_FAILURE", "AUTH_SUCCESS") + "\n"); break;
            case "remove-middle": File.WriteAllText(dir.Log, string.Join("\n", lines.Where((_, i) => i != 1)) + "\n"); break;
            case "reorder": (lines[1], lines[2]) = (lines[2], lines[1]); File.WriteAllText(dir.Log, string.Join("\n", lines) + "\n"); break;
            case "delete-log": File.Delete(dir.Log); break;
            case "delete-key": File.Delete(dir.Key); break;
            case "oversize": File.WriteAllBytes(dir.Log, new byte[SecurityAuditLog.MaximumBytes + 1]); break;
        }
        log.Record(SecurityEvent.AuthSuccess);
        Assert.False(log.Healthy);
        if (mode == "delete-log") Assert.False(File.Exists(dir.Log));
        if (mode == "delete-key") Assert.False(File.Exists(dir.Key));
    }

    [Fact]
    public void AuditFailureDoesNotMisreportCommittedVaultMutation()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        Guid id;
        using (var session = Session(repo, new Clock()))
        {
            session.Unlock(Master);
            File.Delete(dir.Key);
            id = session.AddCredential(Example);
            Assert.False(session.AuditHealthy);
            Assert.True(session.IsUnlocked);
            Assert.Contains(session.ListEntries(), e => e.Id == id);
        }
        using var reopened = new VaultRepository(dir.Path).Open(Master);
        Assert.Contains(reopened.ListEntries(), e => e.Id == id);
    }

    [Fact]
    public void AuditKeyCannotBeMovedBetweenProfiles()
    {
        using var a = new TestDirectory(); using var b = new TestDirectory();
        var first = new SecurityAuditLog(a.Path); var second = new SecurityAuditLog(b.Path);
        first.Record(SecurityEvent.AuthFailure); second.Record(SecurityEvent.AuthFailure);
        Assert.True(first.Healthy); Assert.True(second.Healthy);
        File.WriteAllBytes(b.Key, File.ReadAllBytes(a.Key));
        second.Record(SecurityEvent.AuthSuccess);
        Assert.False(second.Healthy);
        Assert.True(first.Healthy);
    }

    [Fact]
    public void UnexpectedSecretConsumerFailureLocksAndNeverRecordsExceptionText()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Guid id;
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { id = seed.AddCredential(Example); }
        using var session = Session(repo, new Clock());
        session.Unlock(Master);
        Assert.Throws<NotSupportedException>(() => session.UsePassword(id, _ => throw new NotSupportedException("synthetic sensitive exception text")));
        Assert.False(session.IsUnlocked);
        Assert.DoesNotContain("synthetic sensitive exception text", File.ReadAllText(dir.Log));
        var entries = repo.Audit.ReadVerified();
        Assert.Contains(entries, e => e.Event == "OPERATION_FAILURE");
        Assert.Contains(entries, e => e.Event == "INTEGRITY_FAILURE");
        Assert.DoesNotContain(entries, e => e.Event == "SECRET_ACCESSED");
    }

    [Fact]
    public void FailedAuthenticationStatePollingIsLoggedOncePerEpisode()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        using (var seed = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters())) { }
        using var session = Session(repo, new Clock());
        File.Delete(Path.Combine(dir.Path, "vault.auth"));
        for (int i = 0; i < 10; i++) Assert.NotNull(Record.Exception(() => { _ = session.UnlockRetryAfter; }));
        // Assert.Single(repo.Audit.ReadVerified().Where(e => e.Event == "INTEGRITY_FAILURE"));
        Assert.Single(repo.Audit.ReadVerified(), e => e.Event == "INTEGRITY_FAILURE");
    }

    private static VaultSessionManager Session(VaultRepository repo, Clock clock)
        => new(repo, clock, TimeSpan.FromMinutes(5), startBackgroundTimer: false);
    private sealed class Clock : ISessionClock
    {
        private DateTimeOffset _now = new(2031, 1, 1, 0, 0, 0, TimeSpan.Zero);
        private long _ticks;
        public DateTimeOffset UtcNow => _now;
        public long GetTimestamp() => _ticks;
        public TimeSpan GetElapsedTime(long start) => TimeSpan.FromTicks(_ticks - start);
        internal void Advance(TimeSpan span) { _now += span; _ticks += span.Ticks; }
    }
    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SPM-audit-test-" + Guid.NewGuid().ToString("N"));
        internal string Log => System.IO.Path.Combine(Path, "audit", SecurityAuditLog.LogFileName);
        internal string Key => System.IO.Path.Combine(Path, "audit", SecurityAuditLog.KeyFileName);
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, true); }
    }
}

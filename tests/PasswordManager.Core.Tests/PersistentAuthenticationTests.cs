using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using Xunit;

namespace PasswordManager.Core.Tests;

public sealed class PersistentAuthenticationTests
{
    private const string Master = "Synthetic-Master-Password-For-Authentication";
    private static CredentialInput Example => new() { Title = "Synthetic account", Password = "Synthetic credential password" };

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 0)]
    [InlineData(2, 0)]
    [InlineData(3, 5)]
    [InlineData(4, 15)]
    [InlineData(5, 30)]
    [InlineData(6, 60)]
    [InlineData(7, 120)]
    [InlineData(8, 300)]
    [InlineData(9, 600)]
    [InlineData(15, 38400)]
    [InlineData(27, 157286400)]
    [InlineData(28, 157680000)]
    [InlineData(int.MaxValue, 157680000)]
    public void PolicyUsesBoundedExponentialDelay(int failures, int seconds)
        => Assert.Equal(TimeSpan.FromSeconds(seconds), AuthenticationDelay.ForFailures(failures));

    [Fact]
    public void FailureCounterAndDeadlineSurviveSessionAndRepositoryRestart()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        // Invalid candidates are also counted, without invoking expensive KDF work.
        using (var first = Session(dir.Path, clock))
        {
            Fail(first); Fail(first); Fail(first);
            Assert.Equal(TimeSpan.FromSeconds(5), first.UnlockRetryAfter);
        }
        using (var second = Session(dir.Path, clock))
        {
            Assert.Equal(TimeSpan.FromSeconds(5), second.UnlockRetryAfter);
            Assert.Throws<InvalidOperationException>(() => second.Unlock(Master));
            clock.Advance(TimeSpan.FromSeconds(5));
            Fail(second);
            Assert.Equal(TimeSpan.FromSeconds(15), second.UnlockRetryAfter);
        }
        clock.Advance(TimeSpan.FromSeconds(15));
        using var third = Session(dir.Path, clock);
        third.Unlock(Master);
        Assert.True(third.IsUnlocked);
        third.Lock();
        Fail(third);
        Assert.Equal(TimeSpan.Zero, third.UnlockRetryAfter);
    }

    [Fact]
    public void RepositoryCannotBypassAnActiveDelay()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using (var session = Session(dir.Path, clock)) { Fail(session); Fail(session); Fail(session); }
        var repository = new VaultRepository(dir.Path);
        Assert.Throws<InvalidOperationException>(() => repository.Open(Master.AsSpan(), clock));
        clock.Advance(TimeSpan.FromSeconds(5));
        using var vault = repository.Open(Master.AsSpan(), clock);
        Assert.Empty(vault.ListEntries());
    }

    [Fact]
    public void SimulatedTimeReachesFiveYearCapWithoutOverflow()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using var session = Session(dir.Path, clock);
        for (int i = 1; i <= 30; i++)
        {
            Fail(session);
            TimeSpan expected = AuthenticationDelay.ForFailures(i);
            Assert.Equal(expected, session.UnlockRetryAfter);
            if (i < 30) clock.Advance(expected);
        }
        Assert.Equal(TimeSpan.FromDays(1825), session.UnlockRetryAfter);
    }

    [Fact]
    public void ClockRollbackDoesNotShortenRemainingDelay()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using (var session = Session(dir.Path, clock)) { Fail(session); Fail(session); Fail(session); }
        clock.Advance(TimeSpan.FromHours(-1));
        using var reopened = Session(dir.Path, clock);
        Assert.Equal(TimeSpan.FromHours(1) + TimeSpan.FromSeconds(5), reopened.UnlockRetryAfter);
        Assert.Throws<InvalidOperationException>(() => reopened.Unlock(Master));
    }

    [Fact]
    public void InterruptedAttemptRemainsChargedOnRestart()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using (var session = Session(dir.Path, clock)) { Fail(session); Fail(session); }
        // Simulate process termination just after durable charge and before KDF.
        var store = new VaultFileStore(dir.Path);
        var state = new AuthenticationStateStore(store);
        using (store.AcquireLock())
        {
            using var snapshot = store.ReadSnapshot();
            byte[] binding = AuthenticationStateStore.Binding(snapshot.Document);
            state.Write(state.Read(binding).Charge(clock.UtcNow), binding);
        }
        using var restarted = Session(dir.Path, clock);
        Assert.Equal(TimeSpan.FromSeconds(5), restarted.UnlockRetryAfter);
        Assert.Throws<InvalidOperationException>(() => restarted.Unlock(Master));
    }

    [Fact]
    public void OtherInstanceCannotChangeAuthenticationStateDuringActiveSession()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using var first = Session(dir.Path, clock);
        first.Unlock(Master);
        byte[] before = File.ReadAllBytes(dir.Auth);
        using var second = Session(dir.Path, clock);
        Assert.ThrowsAny<IOException>(() => second.Unlock("short"));
        Assert.Equal(before, File.ReadAllBytes(dir.Auth));
        Assert.True(first.IsUnlocked);
    }

    [Theory]
    [InlineData("delete")]
    [InlineData("corrupt")]
    [InlineData("oversize")]
    public void MissingOrInvalidStateFailsClosedAfterEnrollment(string mode)
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        if (mode == "delete") File.Delete(dir.Auth);
        else if (mode == "corrupt") File.WriteAllBytes(dir.Auth, new byte[32]);
        else File.WriteAllBytes(dir.Auth, new byte[4097]);
        using var session = Session(dir.Path, new TestClock());
        Assert.NotNull(Record.Exception(() => session.Unlock(Master)));
        Assert.NotNull(Record.Exception(() => { _ = session.UnlockRetryAfter; }));
        Assert.False(session.IsUnlocked);
        Assert.False(session.CanCreateVault);
    }

    [Fact]
    public void AuthStateTamperingLocksActiveSessionBeforePasswordAccess()
    {
        using var dir = new TestDirectory();
        Guid id = Seed(dir.Path, true);
        using var session = Session(dir.Path, new TestClock());
        session.Unlock(Master);
        File.Delete(dir.Auth);
        bool delivered = false;
        Assert.ThrowsAny<IOException>(() => session.UsePassword(id, _ => delivered = true));
        Assert.False(delivered);
        Assert.False(session.IsUnlocked);
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void DifferentProfilesCannotReadEditCopyOrDeleteEachOthersRecords()
    {
        using var dir = new TestDirectory();
        string a = LocalProfile.DirectoryFor(dir.Path, "Alice");
        string b = LocalProfile.DirectoryFor(dir.Path, "Bob");
        Guid idA = Seed(a, true);
        Guid idB = Seed(b, true);
        using var alice = Session(a, new TestClock());
        using var bob = Session(b, new TestClock());
        alice.Unlock(Master); bob.Unlock(Master);
        Assert.Equal(idA, Assert.Single(alice.ListEntries()).Id);
        Assert.Equal(idB, Assert.Single(bob.ListEntries()).Id);
        Assert.Throws<KeyNotFoundException>(() => alice.GetCredentialMetadata(idB));
        Assert.Throws<KeyNotFoundException>(() => alice.UsePassword(idB, _ => throw new Exception("Unexpected delivery")));
        Assert.False(alice.UpdateCredential(idB, Example));
        Assert.False(alice.DeleteCredential(idB));
        Assert.True(alice.IsUnlocked);
        Assert.Equal(idB, Assert.Single(bob.ListEntries()).Id);
    }

    [Fact]
    public void CopiedAuthenticationStateFromAnotherProfileCannotBeUsed()
    {
        using var dir = new TestDirectory();
        string a = LocalProfile.DirectoryFor(dir.Path, "Alice");
        string b = LocalProfile.DirectoryFor(dir.Path, "Bob");
        Seed(a); Seed(b);
        File.WriteAllBytes(Path.Combine(b, "vault.auth"), File.ReadAllBytes(Path.Combine(a, "vault.auth")));
        using var bob = Session(b, new TestClock());
        Assert.Throws<CryptographicException>(() => bob.Unlock(Master));
        Assert.False(bob.IsUnlocked);
    }

    [Fact]
    public void ReplacingVaultWithAnotherProfilesVaultIsRejectedEvenWithSamePassword()
    {
        using var dir = new TestDirectory();
        string a = LocalProfile.DirectoryFor(dir.Path, "Alice");
        string b = LocalProfile.DirectoryFor(dir.Path, "Bob");
        Seed(a); Seed(b);
        File.WriteAllBytes(Path.Combine(b, "vault.spm"), File.ReadAllBytes(Path.Combine(a, "vault.spm")));
        using var bob = Session(b, new TestClock());
        Assert.Throws<CryptographicException>(() => bob.Unlock(Master));
        Assert.False(bob.IsUnlocked);
    }

    [Theory]
    [InlineData("")]
    [InlineData("../other")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("C:drive")]
    [InlineData("_start")]
    [InlineData("a space")]
    [InlineData("é")]
    [InlineData("123456789012345678901234567890123")]
    public void ProfileIdentifierCannotBeUsedAsAPath(string name)
        => Assert.Throws<ArgumentException>(() => LocalProfile.Normalize(name));

    [Fact]
    public void ProfileIdentifierIsCaseInsensitiveAndDefaultKeepsOriginalPath()
    {
        Assert.Equal("alice_01", LocalProfile.Normalize("Alice_01"));
        string root = Path.Combine(Path.GetTempPath(), "synthetic");
        Assert.Equal(root, LocalProfile.DirectoryFor(root, "DEFAULT"));
        Assert.Equal(Path.Combine(root, "profiles", "profile-con"), LocalProfile.DirectoryFor(root, "CON"));
    }

    private static Guid Seed(string path, bool record = false)
    {
        using var vault = new VaultRepository(path).CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters());
        return record ? vault.AddCredential(Example) : Guid.Empty;
    }
    private static VaultSessionManager Session(string path, TestClock clock)
        => new(new VaultRepository(path), clock, TimeSpan.FromMinutes(5), startBackgroundTimer: false);
    private static void Fail(VaultSessionManager session)
        => Assert.Throws<CryptographicException>(() => session.Unlock("short"));

    private sealed class TestClock : ISessionClock
    {
        private DateTimeOffset _now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
        private long _ticks;
        public DateTimeOffset UtcNow => _now;
        public long GetTimestamp() => _ticks;
        public TimeSpan GetElapsedTime(long sinceTimestamp) => TimeSpan.FromTicks(_ticks - sinceTimestamp);
        internal void Advance(TimeSpan value) { _now = _now.Add(value); if (value > TimeSpan.Zero) _ticks += value.Ticks; }
    }
    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SPM-auth-test-" + Guid.NewGuid().ToString("N"));
        internal string Auth => System.IO.Path.Combine(Path, "vault.auth");
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, true); }
    }
}

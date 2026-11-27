using System.Security.AccessControl;
using System.Security.Principal;
using PasswordManager.Core.Models;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using Xunit;

namespace PasswordManager.Core.Tests;

public sealed class VaultIntegrityMonitoringTests
{
    private const string Master = "Synthetic-Master-Password-For-Integrity-Tests";
    private const string Secret = "Synthetic-Record-Password";
    private static CredentialInput Entry(string title = "Synthetic service") => new()
    { Title = title, Username = "test-user", Password = Secret, Notes = "Test only" };

    private static Guid Seed(VaultRepository repository)
    {
        using var vault = repository.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters());
        return vault.AddCredential(Entry());
    }

    private static VaultSessionManager Open(VaultRepository repo, bool background = false,
        bool watch = true, TestClock? clock = null)
    {
        var session = new VaultSessionManager(repo, clock ?? new TestClock(),
            TimeSpan.FromMinutes(5), startBackgroundTimer: background, watchFileChanges: watch);
        try { session.Unlock(Master); return session; }
        catch { session.Dispose(); throw; }
    }

    [Theory]
    [InlineData("list")]
    [InlineData("metadata")]
    [InlineData("copy")]
    [InlineData("add")]
    [InlineData("update")]
    [InlineData("delete")]
    public void EveryRecordOperationDeniesAccessWhenFileIsMissing(string operation)
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Guid id = Seed(repo);
        using var session = Open(repo);
        File.Delete(dir.VaultFile);
        bool callbackRan = false;
        Exception? error = Record.Exception(() =>
        {
            switch (operation)
            {
                case "list": session.ListEntries(); break;
                case "metadata": session.GetCredentialMetadata(id); break;
                case "copy": session.UsePassword(id, _ => callbackRan = true); break;
                case "add": session.AddCredential(Entry()); break;
                case "update": session.UpdateCredential(id, Entry("Changed")); break;
                case "delete": session.DeleteCredential(id); break;
                default: throw new ArgumentOutOfRangeException(nameof(operation));
            }
        });
        Assert.NotNull(error);
        Assert.False(callbackRan);
        Assert.False(session.IsUnlocked);
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
        Assert.False(session.CanCreateVault);
        Assert.False(File.Exists(dir.VaultFile));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void WatcherLocksWithoutUserAction(bool delete)
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        // Frozen clock isolates watcher behavior from the periodic timer.
        using var session = Open(repo, background: true);
        if (delete) File.Delete(dir.VaultFile);
        else File.AppendAllText(dir.VaultFile, " ");
        Assert.True(SpinWait.SpinUntil(() => !session.IsUnlocked, TimeSpan.FromSeconds(5)));
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void PeriodicCheckLocksWhenWatcherIsDisabled()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        var clock = new TestClock();
        using var session = Open(repo, background: true, watch: false, clock: clock);
        File.AppendAllText(dir.VaultFile, " ");
        Assert.True(session.IsUnlocked);
        clock.Advance(TimeSpan.FromSeconds(5));
        Assert.True(SpinWait.SpinUntil(() => !session.IsUnlocked, TimeSpan.FromSeconds(5)));
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void AuthorizedWritesAndPollingDoNotLockOrExtendIdleDeadline()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Guid id = Seed(repo);
        var clock = new TestClock();
        using var session = Open(repo, background: true, clock: clock);
        Guid second = session.AddCredential(Entry("Second"));
        Assert.True(session.UpdateCredential(id, Entry("Updated")));
        Assert.True(session.DeleteCredential(second));
        Assert.Equal("Updated", Assert.Single(session.ListEntries()).Title);
        clock.Advance(TimeSpan.FromSeconds(6));
        Thread.Sleep(800); // Allow queued watcher and timer callbacks to run.
        Assert.True(session.IsUnlocked);
        Assert.Equal(TimeSpan.FromMinutes(5) - TimeSpan.FromSeconds(6), session.TimeUntilAutoLock);
    }

    [Fact]
    public void OlderValidVaultIsRejectedDuringActiveSession()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        byte[] old = File.ReadAllBytes(dir.VaultFile);
        using var session = Open(repo);
        session.AddCredential(Entry("Newer"));
        File.WriteAllBytes(dir.VaultFile, old);
        Assert.Throws<InvalidDataException>(() => session.ListEntries());
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void MissingVaultCannotBeRecreatedAfterRestartWhileMarkerRemains()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        File.Delete(dir.VaultFile);
        var restarted = new VaultRepository(dir.Path);
        Assert.False(restarted.VaultExists);
        Assert.False(restarted.CanCreateVault);
        Assert.Throws<IOException>(() => restarted.CreateNew(Master));
        Assert.False(File.Exists(dir.VaultFile));
    }

    [Fact]
    public void LegacyVaultMigratesAuthenticationStateBeforeFirstAttempt()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Guid id = Seed(repo);
        byte[] before = File.ReadAllBytes(dir.VaultFile);
        File.Delete(dir.Marker);
        File.Delete(System.IO.Path.Combine(dir.Path, "vault.auth"));
        var restarted = new VaultRepository(dir.Path);
        Assert.ThrowsAny<System.Security.Cryptography.CryptographicException>(() => restarted.Open("Wrong-Synthetic-Master-Password"));
        Assert.True(File.Exists(dir.Marker));
        Assert.True(File.Exists(System.IO.Path.Combine(dir.Path, "vault.auth")));
        using var session = Open(restarted);
        Assert.True(File.Exists(dir.Marker));
        Assert.Equal(before, File.ReadAllBytes(dir.VaultFile));
        session.UsePassword(id, password => Assert.True(password.SequenceEqual(Secret.AsSpan())));
    }

    [Fact]
    public void DeletedMarkerLocksOnNextOperation()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        using var session = Open(repo);
        File.Delete(dir.Marker);
        Assert.ThrowsAny<IOException>(() => session.ListEntries());
        Assert.False(session.IsUnlocked);
        Assert.False(session.CanCreateVault);
    }

    [Fact]
    public void ChangedTimestampWithoutChangedBytesStillLocksSession()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        using var session = Open(repo);
        File.SetLastWriteTimeUtc(dir.VaultFile, DateTime.UtcNow.AddDays(-1));
        Assert.Throws<InvalidDataException>(() => session.ListEntries());
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void UnexpectedWindowsFilePermissionIsRejected()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        using var session = Open(repo);
        var file = new FileInfo(dir.VaultFile);
        var acl = file.GetAccessControl();
        acl.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            FileSystemRights.Read, AccessControlType.Allow));
        file.SetAccessControl(acl);
        Assert.Throws<UnauthorizedAccessException>(() => session.ListEntries());
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void RenameLocksSessionWithoutUserAction()
    {
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Seed(repo);
        using var session = Open(repo, background: true);
        File.Move(dir.VaultFile, dir.VaultFile + ".renamed");
        Assert.True(SpinWait.SpinUntil(() => !session.IsUnlocked, TimeSpan.FromSeconds(5)));
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void ReadHandlePreventsOrdinaryDeletionDuringPasswordUseOnWindows()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var dir = new TestDirectory();
        var repo = new VaultRepository(dir.Path);
        Guid id = Seed(repo);
        using var session = Open(repo);
        session.UsePassword(id, password =>
        {
            Assert.True(password.SequenceEqual(Secret.AsSpan()));
            Exception? error = Record.Exception(() => File.Delete(dir.VaultFile));
            Assert.NotNull(error);
            Assert.True(File.Exists(dir.VaultFile));
        });
        Assert.True(session.IsUnlocked);
    }

    private sealed class TestClock : ISessionClock
    {
        private long _ticks;
        public long GetTimestamp() => Interlocked.Read(ref _ticks);
        public TimeSpan GetElapsedTime(long sinceTimestamp) => TimeSpan.FromTicks(GetTimestamp() - sinceTimestamp);
        internal void Advance(TimeSpan duration) => Interlocked.Add(ref _ticks, duration.Ticks);
    }

    private sealed class TestDirectory : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "spm-integrity-" + Guid.NewGuid().ToString("N"));
        public string VaultFile => System.IO.Path.Combine(Path, VaultFileStore.FileName);
        public string Marker => System.IO.Path.Combine(Path, VaultFileStore.MarkerName);
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, recursive: true); }
    }
}

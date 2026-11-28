using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;

namespace PasswordManager.Core.Tests;

public sealed class ProfileDiscoveryTests
{
    private static readonly string[] DefaultProfiles = ["default"];
    private static readonly string[] SortedProfiles = ["default", "alice", "zeta"];
    private static readonly string[] ValidProfiles = ["default", "ok"];

    [Fact]
    public void MissingRootListsDefaultWithoutCreatingAnything()
    {
        using var root = new TestDirectory();
        Assert.Equal(DefaultProfiles, LocalProfile.Discover(root.Path));
        Assert.False(Directory.Exists(root.Path));
    }

    [Fact]
    public void ListsCanonicalProfilesInStableOrderWithoutOpeningVaults()
    {
        using var root = new TestDirectory();
        Directory.CreateDirectory(LocalProfile.DirectoryFor(root.Path, "zeta"));
        Directory.CreateDirectory(LocalProfile.DirectoryFor(root.Path, "alice"));
        Assert.Equal(SortedProfiles, LocalProfile.Discover(root.Path));
        Assert.Empty(Directory.EnumerateFileSystemEntries(LocalProfile.DirectoryFor(root.Path, "alice")));
    }

    [Fact]
    public void IgnoresFilesAndInvalidDirectoryNames()
    {
        using var root = new TestDirectory();
        string parent = Directory.CreateDirectory(System.IO.Path.Combine(root.Path, "profiles")).FullName;
        foreach (string name in new[] { "ordinary", "profile-", "profile-_bad", "profile-a space", "profile-default" })
            Directory.CreateDirectory(System.IO.Path.Combine(parent, name));
        File.WriteAllText(System.IO.Path.Combine(parent, "profile-file"), "not a directory");
        Directory.CreateDirectory(System.IO.Path.Combine(parent, "profile-ok"));
        Assert.Equal(ValidProfiles, LocalProfile.Discover(root.Path));
    }

    [Fact]
    public void RejectsFileAtProfileRoot()
    {
        using var root = new TestDirectory();
        Directory.CreateDirectory(root.Path);
        File.WriteAllText(System.IO.Path.Combine(root.Path, "profiles"), "not a directory");
        Assert.Throws<IOException>(() => LocalProfile.Discover(root.Path));
    }

    [Fact]
    public void BoundsDirectoryEnumeration()
    {
        using var root = new TestDirectory();
        string parent = Directory.CreateDirectory(System.IO.Path.Combine(root.Path, "profiles")).FullName;
        for (int i = 0; i < 1025; i++) File.WriteAllText(System.IO.Path.Combine(parent, "entry-" + i), "");
        Assert.Throws<IOException>(() => LocalProfile.Discover(root.Path));
    }

    [Fact]
    public void SwitchingSessionsDoesNotResetProfileCooldownOrExposeAnotherVault()
    {
        using var root = new TestDirectory();
        const string master = "Synthetic profile selection master password";
        string alicePath = LocalProfile.DirectoryFor(root.Path, "alice");
        string bobPath = LocalProfile.DirectoryFor(root.Path, "bob");
        Guid aliceId, bobId;
        using (var vault = new VaultRepository(alicePath).CreateNewWithParameters(master,
            Argon2idKeyDerivationTests.TestParameters()))
            aliceId = vault.AddCredential(new CredentialInput { Title = "Alice synthetic", Password = "Alice synthetic password" });
        using (var vault = new VaultRepository(bobPath).CreateNewWithParameters(master,
            Argon2idKeyDerivationTests.TestParameters()))
            bobId = vault.AddCredential(new CredentialInput { Title = "Bob synthetic", Password = "Bob synthetic password" });
        var clock = new TestClock();
        using var alice = Session(alicePath, clock);
        for (int i = 0; i < 3; i++) Assert.Throws<CryptographicException>(() => alice.Unlock("short"));
        Assert.Equal(TimeSpan.FromSeconds(5), alice.UnlockRetryAfter);
        alice.Dispose();
        Assert.Throws<ObjectDisposedException>(() => { _ = alice.IsUnlocked; });
        using (var bob = Session(bobPath, clock))
        {
            Assert.Equal(TimeSpan.Zero, bob.UnlockRetryAfter);
            bob.Unlock(master);
            Assert.Equal(bobId, Assert.Single(bob.ListEntries()).Id);
            Assert.Throws<KeyNotFoundException>(() => bob.GetCredentialMetadata(aliceId));
            bob.Lock();
        }
        using var returned = Session(alicePath, clock);
        Assert.False(returned.IsUnlocked);
        Assert.Equal(TimeSpan.FromSeconds(5), returned.UnlockRetryAfter);
        Assert.Throws<InvalidOperationException>(() => returned.Unlock(master));
        clock.Advance(TimeSpan.FromSeconds(5));
        returned.Unlock(master);
        Assert.Equal(aliceId, Assert.Single(returned.ListEntries()).Id);
        Assert.Throws<KeyNotFoundException>(() => returned.GetCredentialMetadata(bobId));
    }

    private static VaultSessionManager Session(string path, TestClock clock)
        => new(new VaultRepository(path), clock, TimeSpan.FromMinutes(5), startBackgroundTimer: false);

    private sealed class TestClock : ISessionClock
    {
        private DateTimeOffset _now = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
        private long _ticks;
        public DateTimeOffset UtcNow => _now;
        public long GetTimestamp() => _ticks;
        public TimeSpan GetElapsedTime(long sinceTimestamp) => TimeSpan.FromTicks(_ticks - sinceTimestamp);
        internal void Advance(TimeSpan value) { _now = _now.Add(value); _ticks += value.Ticks; }
    }

    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SPM-profile-list-" + Guid.NewGuid().ToString("N"));
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, true); }
    }
}

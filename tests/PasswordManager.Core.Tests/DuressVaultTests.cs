using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using PasswordManager.Core.Validation;
using Xunit;

namespace PasswordManager.Core.Tests;

public sealed class DuressVaultTests
{
    private const string Master = "Test-primary-master-password";
    private const string Alternative = "Test-alternative-password";
    private const string Secret = "Synthetic primary record password";
    private static CredentialInput Primary => new() { Title = "Primary test entry", Password = Secret };
    private static CredentialInput Other => new() { Title = "Other test entry", Password = "Synthetic replacement password" };

    [Fact]
    public void BothPasswordsOpenDifferentPersistentRecords()
    {
        using var dir = new TestDirectory();
        Guid realId = Seed(dir.Path);
        Guid decoyId;
        using (var decoy = new VaultRepository(dir.Path).Open(Alternative))
        {
            var entries = decoy.ListEntries();
            Assert.Equal(6, entries.Count);
            Assert.DoesNotContain(entries, e => e.Id == realId);
            decoyId = entries[0].Id;
            decoy.UsePassword(decoyId, secret => Assert.Equal(24, secret.Length));
        }
        using (var real = new VaultRepository(dir.Path).Open(Master))
        {
            Assert.Equal(realId, Assert.Single(real.ListEntries()).Id);
            real.UsePassword(realId, secret => Assert.True(secret.SequenceEqual(Secret.AsSpan())));
        }
        using var reopened = new VaultRepository(dir.Path).Open(Alternative);
        Assert.Contains(reopened.ListEntries(), e => e.Id == decoyId);
    }

    [Fact]
    public void DecoyWritesNeverChangePrimaryEncryptedCompartment()
    {
        using var dir = new TestDirectory();
        Guid realId = Seed(dir.Path);
        var before = Read(dir.Path);
        byte[] realBytes = PrimaryBytes(before);
        Guid added;
        using (var decoy = new VaultRepository(dir.Path).Open(Alternative))
        {
            Guid existing = decoy.ListEntries()[0].Id;
            Assert.Throws<KeyNotFoundException>(() => decoy.GetCredentialMetadata(realId));
            Assert.Throws<KeyNotFoundException>(() => decoy.UsePassword(realId, _ => { }));
            Assert.False(decoy.UpdateCredential(realId, Other));
            Assert.False(decoy.DeleteCredential(realId));
            Assert.True(decoy.DeleteCredential(existing));
            added = decoy.AddCredential(Other);
            Assert.True(decoy.UpdateCredential(added, new CredentialInput { Title = "Changed", Password = "replacement" }));
        }
        Assert.Equal(realBytes, PrimaryBytes(Read(dir.Path)));
        using var real = new VaultRepository(dir.Path).Open(Master);
        Assert.Equal(realId, Assert.Single(real.ListEntries()).Id);
        Assert.Throws<KeyNotFoundException>(() => real.UsePassword(added, _ => { }));
        Assert.False(real.DeleteCredential(added));
    }

    [Fact]
    public void PrimaryWritesPreserveDecoyCiphertextAndRecords()
    {
        using var dir = new TestDirectory();
        Guid id = Seed(dir.Path);
        byte[] before = StrictVaultJson.Serialize(Read(dir.Path).Decoy!);
        using (var real = new VaultRepository(dir.Path).Open(Master))
        {
            Assert.True(real.UpdateCredential(id, Other));
            real.AddCredential(Primary);
        }
        Assert.Equal(before, StrictVaultJson.Serialize(Read(dir.Path).Decoy!));
        using var decoy = new VaultRepository(dir.Path).Open(Alternative);
        Assert.Equal(6, decoy.ListEntries().Count);
    }

    [Fact]
    public void IndependentKeysCannotDecryptOtherIndex()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var document = Read(dir.Path);
        var decoy = document.Decoy!;
        Assert.NotEqual(document.Kdf!.Salt, decoy.Kdf!.Salt);
        byte[] primary = VaultKeyManager.UnwrapVaultKey(Master, document.Kdf, document.WrappedVaultKey);
        byte[] alternative = VaultKeyManager.UnwrapVaultKey(Alternative, decoy.Kdf, decoy.WrappedVaultKey);
        try
        {
            Assert.False(CryptographicOperations.FixedTimeEquals(primary, alternative));
            Assert.Throws<CryptographicException>(() => UnlockedVault.DecryptIndex(alternative, document.Index));
            Assert.Throws<CryptographicException>(() => UnlockedVault.DecryptIndex(primary, decoy.Index));
            Assert.Throws<CryptographicException>(() => VaultKeyManager.UnwrapVaultKey(Alternative, document.Kdf, document.WrappedVaultKey));
        }
        finally { CryptographicOperations.ZeroMemory(primary); CryptographicOperations.ZeroMemory(alternative); }
    }

    [Theory]
    [InlineData("")]
    [InlineData("short")]
    [InlineData(Master)]
    [InlineData("            ")]
    public void InvalidAlternativeRejectedBeforeCreation(string candidate)
    {
        using var dir = new TestDirectory();
        Assert.Throws<ArgumentException>(() => new VaultRepository(dir.Path).CreateNew(Master.AsSpan(), candidate.AsSpan()));
        Assert.False(File.Exists(dir.Vault));
    }

    [Fact]
    public void ExistingVaultCanEnrollWithoutLosingPrimaryRecords()
    {
        using var dir = new TestDirectory();
        Guid id;
        using (var real = new VaultRepository(dir.Path).CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters()))
            id = real.AddCredential(Primary);
        byte[] before = PrimaryBytes(Read(dir.Path));
        using (var session = Session(dir.Path, new TestClock()))
        {
            session.ConfigureAlternative(Master.AsSpan(), Alternative.AsSpan());
            Assert.Equal(id, Assert.Single(session.ListEntries()).Id);
        }
        Assert.Equal(before, PrimaryBytes(Read(dir.Path)));
        using var decoy = new VaultRepository(dir.Path).Open(Alternative);
        Assert.Equal(6, decoy.ListEntries().Count);
    }

    [Fact]
    public void DecoyCannotReconfigureAlternative()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        using var session = Session(dir.Path, new TestClock());
        Assert.Throws<CryptographicException>(() => session.ConfigureAlternative(Alternative.AsSpan(), "Another-alternative-password".AsSpan()));
        Assert.False(session.IsUnlocked);
        session.Unlock(Alternative);
        Assert.Equal(6, session.ListEntries().Count);
    }

    [Fact]
    public void BothPasswordsSharePersistentDelayAndReset()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var clock = new TestClock();
        using (var session = Session(dir.Path, clock))
            for (int i = 0; i < 3; i++) Assert.Throws<CryptographicException>(() => session.Unlock("short"));
        using var restarted = Session(dir.Path, clock);
        Assert.Equal(TimeSpan.FromSeconds(5), restarted.UnlockRetryAfter);
        Assert.Throws<InvalidOperationException>(() => restarted.Unlock(Alternative));
        Assert.Throws<InvalidOperationException>(() => restarted.Unlock(Master));
        clock.Advance(TimeSpan.FromSeconds(5));
        restarted.Unlock(Alternative);
        restarted.Lock();
        Assert.Throws<CryptographicException>(() => restarted.Unlock("short"));
        Assert.Equal(TimeSpan.Zero, restarted.UnlockRetryAfter);
        restarted.Unlock(Master);
        Assert.Single(restarted.ListEntries());
    }

    [Fact]
    public void ValidLengthWrongPasswordDoesNotOpenEitherCompartment()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        using var session = Session(dir.Path, new TestClock());
        Assert.Throws<CryptographicException>(() => session.Unlock("Incorrect-long-test-password"));
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void ExistingAlternativeCannotBeOverwrittenUsingMaster()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        byte[] before = File.ReadAllBytes(dir.Vault);
        using var session = Session(dir.Path, new TestClock());
        Assert.Throws<CryptographicException>(() => session.ConfigureAlternative(Master.AsSpan(), "Different-alternative-password".AsSpan()));
        Assert.False(session.IsUnlocked);
        Assert.Equal(before, File.ReadAllBytes(dir.Vault));
        session.Unlock(Alternative);
        Assert.Equal(6, session.ListEntries().Count);
    }

    [Fact]
    public void RemovingDecoyFromEnrolledContainerRejectsAuthentication()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        var doc = Read(dir.Path);
        doc.Decoy = null;
        File.WriteAllBytes(dir.Vault, StrictVaultJson.Serialize(doc));
        using var session = Session(dir.Path, new TestClock());
        Assert.Throws<CryptographicException>(() => session.Unlock(Master));
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void DeletingContainerWhileDecoyUnlockedDeniesCopy()
    {
        using var dir = new TestDirectory();
        Seed(dir.Path);
        using var session = Session(dir.Path, new TestClock());
        session.Unlock(Alternative);
        Guid id = session.ListEntries()[0].Id;
        File.Delete(dir.Vault);
        bool called = false;
        Assert.ThrowsAny<IOException>(() => session.UsePassword(id, _ => called = true));
        Assert.False(called);
        Assert.False(session.IsUnlocked);
    }

    [Fact]
    public void NestedAndOversizedDecoyArraysRejectedBeforeDeserialization()
    {
        const string prefix = "{\"records\":[],\"decoy\":";
        string array = string.Join(",", Enumerable.Repeat("{}", ValidationLimits.VaultMaxRecords + 1));
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultFileDocument>(System.Text.Encoding.UTF8.GetBytes(prefix + "{\"records\":[" + array + "]}}")));
        Assert.Throws<InvalidDataException>(() => StrictVaultJson.Deserialize<VaultFileDocument>((prefix + "{\"records\":[],\"decoy\":{\"records\":[]}}}").Select(c => (byte)c).ToArray()));
    }

    private static Guid Seed(string path)
    {
        using var vault = new VaultRepository(path).CreateNewWithParameters(Master.AsSpan(), Argon2idKeyDerivationTests.TestParameters(), Alternative.AsSpan());
        return vault.AddCredential(Primary);
    }
    private static VaultFileDocument Read(string path) => StrictVaultJson.Deserialize<VaultFileDocument>(File.ReadAllBytes(System.IO.Path.Combine(path, "vault.spm")));
    private static byte[] PrimaryBytes(VaultFileDocument doc) { doc.Decoy = null; return StrictVaultJson.Serialize(doc); }
    private static VaultSessionManager Session(string path, TestClock clock)
        => new(new VaultRepository(path), clock, TimeSpan.FromMinutes(5), startBackgroundTimer: false);
    private sealed class TestClock : ISessionClock
    {
        public DateTimeOffset UtcNow { get; private set; } = new(2030, 1, 1, 0, 0, 0, TimeSpan.Zero);
        public long GetTimestamp() => UtcNow.UtcTicks;
        public TimeSpan GetElapsedTime(long sinceTimestamp) => TimeSpan.FromTicks(GetTimestamp() - sinceTimestamp);
        internal void Advance(TimeSpan by) => UtcNow = UtcNow.Add(by);
    }
    private sealed class TestDirectory : IDisposable
    {
        internal string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "SPM-duress-test-" + Guid.NewGuid().ToString("N"));
        internal string Vault => System.IO.Path.Combine(Path, "vault.spm");
        public void Dispose() { if (Directory.Exists(Path)) Directory.Delete(Path, true); }
    }
}

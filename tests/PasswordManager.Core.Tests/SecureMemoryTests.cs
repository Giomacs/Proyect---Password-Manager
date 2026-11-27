using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;
using PasswordManager.Core.UserManagement;
using PasswordManager.Core.Validation;
using Xunit;

namespace PasswordManager.Core.Tests;

public sealed class SecureMemoryTests
{
    private const string Master = "Synthetic-Master-Password-Only";
    private const string Secret = "  synthetic-\u00e9-\U0001F510-\\\"  ";
    private static CredentialInput Metadata(string title = "Synthetic service") => new()
    { Title = title, Username = "test-user", Url = "https://example.invalid", Notes = "Test note" };

    [Fact]
    public void CharacterBufferClearsEntireAllocationAndRejectsReuse()
    {
        using var buffer = new SensitiveCharBuffer(16);
        Span<char> owned = buffer.Span;
        owned.Fill('x');
        buffer.SetLength(4);
        buffer.Dispose();
        Assert.True(owned.SequenceEqual(new char[16]));
        Assert.Throws<ObjectDisposedException>(() => { _ = buffer.Span.Length; });
    }

    [Fact]
    public void CharacterBufferClearsOnExceptionalExit()
    {
        var buffer = new SensitiveCharBuffer(12);
        Span<char> owned = buffer.Span;
        try
        {
            using (buffer)
            {
                owned.Fill('y');
                throw new InvalidOperationException("Synthetic failure.");
            }
        }
        catch (InvalidOperationException) { }
        Assert.True(owned.SequenceEqual(new char[12]));
    }

    [Fact]
    public void WindowsProtectedKeyErasesInputAndTemporaryLease()
    {
        byte[] raw = Enumerable.Repeat((byte)0x5a, 32).ToArray();
        using var protectedKey = new ProtectedVaultKey(raw);
        Assert.All(raw, value => Assert.Equal((byte)0, value));
        using var lease = protectedKey.Borrow();
        ReadOnlySpan<byte> owned = lease.Span;
        Assert.True(owned.SequenceEqual(Enumerable.Repeat((byte)0x5a, 32).ToArray()));
        lease.Dispose();
        Assert.True(owned.SequenceEqual(new byte[32]));
        Assert.Throws<ObjectDisposedException>(() => { _ = lease.Span.Length; });
        using (var another = protectedKey.Borrow())
            Assert.Equal((byte)0x5a, another.Span[0]);
        protectedKey.Dispose();
        Assert.Throws<ObjectDisposedException>(() => protectedKey.Borrow());
    }

    [Fact]
    public void SpanKeyDerivationMatchesExistingFormat()
    {
        var parameters = Argon2idKeyDerivationTests.TestParameters();
        using var password = new SensitiveCharBuffer(Master.Length);
        Master.AsSpan().CopyTo(password.Span);
        byte[] oldKey = Argon2idKeyDerivation.DeriveKek(Master, parameters);
        byte[] spanKey = Argon2idKeyDerivation.DeriveKek(password.Span, parameters);
        try { Assert.True(oldKey.SequenceEqual(spanKey)); }
        finally
        {
            CryptographicOperations.ZeroMemory(oldKey);
            CryptographicOperations.ZeroMemory(spanKey);
        }
    }

    [Fact]
    public void SavedPasswordRoundTripsWithoutMetadataPasswordAndCanBeKeptOrReplaced()
    {
        using var directory = new TestDirectory();
        var repo = new VaultRepository(directory.Path);
        Guid id;
        using (var vault = repo.CreateNewWithParameters(Master.AsSpan(), Argon2idKeyDerivationTests.TestParameters()))
        {
            id = vault.AddCredential(Metadata(), Secret.AsSpan());
            vault.Save();
        }
        using var session = new VaultSessionManager(repo, new StopwatchSessionClock(),
            TimeSpan.FromMinutes(5), startBackgroundTimer: false);
        session.Unlock(Master.AsSpan());
        CredentialInput metadata = session.GetCredentialMetadata(id);
        Assert.Null(metadata.Password);
        Assert.Equal("test-user", metadata.Username);
        session.UsePassword(id, password => Assert.True(password.SequenceEqual(Secret.AsSpan())));
        Assert.True(session.UpdateCredential(id, Metadata("Changed title"), ReadOnlySpan<char>.Empty,
            keepExistingPassword: true));
        session.UsePassword(id, password => Assert.True(password.SequenceEqual(Secret.AsSpan())));
        Assert.Equal("Changed title", session.GetCredentialMetadata(id).Title);
        Assert.True(session.UpdateCredential(id, Metadata(), "new synthetic password".AsSpan()));
        session.Lock();
        session.Unlock(Master.AsSpan());
        session.UsePassword(id, password => Assert.True(password.SequenceEqual("new synthetic password".AsSpan())));
        session.Lock();
        Assert.Throws<InvalidOperationException>(() => session.UsePassword(id, _ => { }));
    }

    [Fact]
    public void CopyCallbackFailureDoesNotReturnPasswordOrDamageVault()
    {
        using var directory = new TestDirectory();
        var repo = new VaultRepository(directory.Path);
        using var vault = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters());
        Guid id = vault.AddCredential(Metadata(), Secret.AsSpan());
        vault.Save();
        Assert.Throws<InvalidOperationException>(() => vault.UsePassword(id,
            _ => throw new InvalidOperationException("Synthetic clipboard failure.")));
        vault.UsePassword(id, secret => Assert.True(secret.SequenceEqual(Secret.AsSpan())));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void MissingOrModifiedVaultDeniesCopyAndLocksSession(bool delete)
    {
        using var directory = new TestDirectory();
        var repo = new VaultRepository(directory.Path);
        Guid id;
        using (var vault = repo.CreateNewWithParameters(Master, Argon2idKeyDerivationTests.TestParameters()))
        {
            id = vault.AddCredential(Metadata(), Secret.AsSpan());
            vault.Save();
        }
        using var session = new VaultSessionManager(repo, new StopwatchSessionClock(),
            TimeSpan.FromMinutes(5), startBackgroundTimer: false);
        session.Unlock(Master.AsSpan());
        string path = System.IO.Path.Combine(directory.Path, "vault.spm");
        if (delete) File.Delete(path);
        else File.WriteAllText(path, "{}");
        bool called = false;
        Exception? error = Record.Exception(() => session.UsePassword(id, _ => called = true));
        Assert.NotNull(error);
        Assert.False(called);
        Assert.False(session.IsUnlocked);
        Assert.Equal(VaultLockReason.IntegrityFailure, session.LastLockReason);
    }

    [Fact]
    public void RejectsNullInClipboardPasswordWithoutChangingValidWhitespace()
    {
        Assert.False(CredentialValidator.Validate(Metadata(), "abc\0def".AsSpan()).IsValid);
        Assert.True(CredentialValidator.Validate(Metadata(), Secret.AsSpan()).IsValid);
    }

    private sealed class TestDirectory : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "spm-memory-tests-" + Guid.NewGuid().ToString("N"));
        public TestDirectory() => Directory.CreateDirectory(Path);
        public void Dispose() => Directory.Delete(Path, recursive: true);
    }
}

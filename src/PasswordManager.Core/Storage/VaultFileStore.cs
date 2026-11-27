using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Validation;

namespace PasswordManager.Core.Storage;

// A nonsecret identity for the exact bytes authenticated in this session.
internal readonly record struct VaultFileStamp(string Sha256, DateTime LastWriteUtc, DateTime CreationUtc, FileAttributes Attributes);

internal sealed class VaultReadSnapshot : IDisposable
{
    private readonly FileStream _stream;
    internal VaultFileDocument Document { get; }
    internal VaultFileStamp Stamp { get; }
    internal VaultReadSnapshot(FileStream stream, VaultFileDocument document, VaultFileStamp stamp)
        => (_stream, Document, Stamp) = (stream, document, stamp);
    public void Dispose() => _stream.Dispose();
}

/// <summary>Bounded encrypted persistence and cooperative process exclusion.</summary>
internal sealed class VaultFileStore
{
    internal const string FileName = "vault.spm";
    internal const string MarkerName = "vault.initialized";
    private readonly string _folder;
    private readonly string _path;
    private readonly string _lockPath;
    private readonly string _markerPath;

    public VaultFileStore() : this(Path.Combine(Environment.GetFolderPath(
        Environment.SpecialFolder.LocalApplicationData), "SecurePasswordManager")) { }

    internal VaultFileStore(string directory)
    {
        if (string.IsNullOrWhiteSpace(directory)) throw new ArgumentException("Invalid storage directory.");
        _folder = Path.GetFullPath(directory);
        _path = Path.Combine(_folder, FileName);
        _lockPath = Path.Combine(_folder, "vault.lock");
        _markerPath = Path.Combine(_folder, MarkerName);
    }

    internal string Folder => _folder;
    internal string VaultPath => _path;
    public bool Exists => File.Exists(_path);

    // Unlike File.Exists, permission errors must not be interpreted as absence.
    internal bool CanCreate
    {
        get
        {
            try
            {
                RejectAncestorLinks();
                return !PathPresent(_path) && !PathPresent(_markerPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
            { return false; }
        }
    }

    internal FileStream AcquireLock()
    {
        RejectAncestorLinks();
        Directory.CreateDirectory(_folder);
        RejectAncestorLinks();
        RejectLinkIfPresent(_lockPath);
        FileStream? stream = null;
        try
        {
            stream = new FileStream(_lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            VaultFilePermissions.HardenDirectory(_folder);
            return stream;
        }
        catch
        {
            stream?.Dispose();
            throw;
        }
    }

    // Older SPM1 vaults acquire the marker only after successful authentication.
    internal void EnsureEnrollment()
    {
        RejectAncestorLinks();
        RejectLinkIfPresent(_markerPath);
        if (!PathPresent(_markerPath))
        {
            using var stream = new FileStream(_markerPath, FileMode.CreateNew, FileAccess.Write, FileShare.None);
            stream.Write("SPM1\n"u8);
            stream.Flush(flushToDisk: true);
        }
        CheckEnrollment(checkPermissions: false);
        VaultFilePermissions.HardenFile(_markerPath);
        VaultFilePermissions.HardenFile(_path);
    }

    internal void CheckEnrollment(bool checkPermissions = true)
    {
        RejectAncestorLinks();
        RejectLinkIfPresent(_markerPath);
        using var stream = new FileStream(_markerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        Span<byte> marker = stackalloc byte[5];
        if (stream.Length != marker.Length) throw new InvalidDataException("Invalid vault enrollment.");
        stream.ReadExactly(marker);
        if (!marker.SequenceEqual("SPM1\n"u8) || stream.ReadByte() != -1)
            throw new InvalidDataException("Invalid vault enrollment.");
        if (checkPermissions) VaultFilePermissions.VerifyFile(stream);
    }

    // Hold a read-only handle denying ordinary writes/deletion while a record
    // is in use. The caller must dispose it before atomic replacement.
    internal VaultReadSnapshot ReadSnapshot(VaultFileStamp? expected = null, bool enrolled = true)
    {
        RejectAncestorLinks();
        RejectLinkIfPresent(_path);
        if (enrolled)
        {
            VaultFilePermissions.VerifyDirectory(_folder);
            CheckEnrollment();
        }
        var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (enrolled) VaultFilePermissions.VerifyFile(stream);
            long size = stream.Length;
            if (!VaultDocumentValidator.ValidateFileSize(size).IsValid)
                throw new InvalidDataException("Invalid vault data.");
            byte[] data = new byte[checked((int)size)];
            try
            {
                DateTime modified = File.GetLastWriteTimeUtc(_path);
                DateTime created = File.GetCreationTimeUtc(_path);
                FileAttributes attributes = File.GetAttributes(_path);
                stream.ReadExactly(data);
                if (stream.ReadByte() != -1 || modified != File.GetLastWriteTimeUtc(_path) ||
                    created != File.GetCreationTimeUtc(_path) || attributes != File.GetAttributes(_path))
                    throw new InvalidDataException("Vault changed during read.");
                var stamp = new VaultFileStamp(Convert.ToHexString(SHA256.HashData(data)), modified, created, attributes);
                if (expected is { } previous && stamp != previous)
                    throw new InvalidDataException("Vault changed outside the session.");
                var document = StrictVaultJson.Deserialize<VaultFileDocument>(data);
                if (!VaultDocumentValidator.Validate(document).IsValid)
                    throw new InvalidDataException("Invalid vault data.");
                return new VaultReadSnapshot(stream, document, stamp);
            }
            finally { CryptographicOperations.ZeroMemory(data); }
        }
        catch { stream.Dispose(); throw; }
    }

    internal VaultFileStamp Write(VaultFileDocument document, bool createOnly, VaultFileStamp? expected = null)
    {
        RejectAncestorLinks();
        VaultFilePermissions.VerifyDirectory(_folder);
        if (!VaultDocumentValidator.Validate(document).IsValid)
            throw new InvalidDataException("Invalid vault data.");
        byte[] data = StrictVaultJson.Serialize(document);
        string? temporary = null;
        try
        {
            if (!VaultDocumentValidator.ValidateFileSize(data.Length).IsValid)
                throw new InvalidDataException("Vault exceeds its maximum size.");
            string digest = Convert.ToHexString(SHA256.HashData(data));
            temporary = Path.Combine(_folder, ".vault-" + Convert.ToHexString(RandomNumberGenerator.GetBytes(16)) + ".tmp");
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }
            VaultFilePermissions.HardenFile(temporary);
            if (createOnly)
            {
                if (!CanCreate) throw new IOException("Vault already exists or requires recovery.");
                File.Move(temporary, _path);
            }
            else
            {
                if (expected is null) throw new InvalidOperationException("Missing authenticated file identity.");
                // Recheck immediately before replacement. Windows cannot atomically
                // compare file contents and replace by path; a same-user race remains.
                using (ReadSnapshot(expected)) { }
                RejectLinkIfPresent(_path);
                File.Replace(temporary, _path, destinationBackupFileName: null);
            }
            using var saved = ReadSnapshot(enrolled: !createOnly);
            if (!StringComparer.Ordinal.Equals(digest, saved.Stamp.Sha256))
                throw new InvalidDataException("Vault changed during save.");
            return saved.Stamp;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
            if (temporary is not null)
            {
                try { File.Delete(temporary); }
                catch (IOException) { }
                catch (UnauthorizedAccessException) { }
            }
        }
    }

    private void RejectAncestorLinks()
    {
        for (DirectoryInfo? directory = new(_folder); directory is not null; directory = directory.Parent)
            RejectLinkIfPresent(directory.FullName);
    }

    private static bool PathPresent(string path)
    {
        try { _ = File.GetAttributes(path); return true; }
        catch (FileNotFoundException) { return false; }
        catch (DirectoryNotFoundException) { return false; }
    }

    private static void RejectLinkIfPresent(string path)
    {
        try
        {
            if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Vault path is not a regular location.");
        }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
    }
}

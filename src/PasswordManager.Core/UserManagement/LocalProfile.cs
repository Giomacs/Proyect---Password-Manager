using System.Runtime.Versioning;
using System.Security.Principal;

namespace PasswordManager.Core.UserManagement;

/// <summary>Local profile names are identifiers, never caller-supplied paths.</summary>
public static class LocalProfile
{
    private static readonly string[] DefaultProfilePrefix = ["default"];

    public static string Normalize(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        if (name.Length is < 1 or > 32 || !IsLetterOrDigit(name[0]) ||
            name.Any(c => !IsLetterOrDigit(c) && c != '-' && c != '_'))
            throw new ArgumentException("Use 1 to 32 ASCII letters, digits, hyphens or underscores; start with a letter or digit.");
        return name.ToLowerInvariant();
    }

    private static bool IsLetterOrDigit(char c) => c is >= 'a' and <= 'z' or >= 'A' and <= 'Z' or >= '0' and <= '9';

    internal static string DirectoryFor(string root, string name)
    {
        string normalized = Normalize(name);
        return normalized == "default" ? root : Path.Combine(root, "profiles", "profile-" + normalized);
    }

    /// <summary>Lists local profile identifiers, without opening vaults or creating directories.</summary>
    public static IReadOnlyList<string> GetAvailableProfiles()
        => Discover(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "SecurePasswordManager"));

    internal static IReadOnlyList<string> Discover(string root)
    {
        string directory = Path.GetFullPath(Path.Combine(root, "profiles"));
        // Do not enumerate through a junction or symbolic link, including ancestors.
        for (DirectoryInfo? ancestor = new(directory); ancestor is not null; ancestor = ancestor.Parent)
        {
            try
            {
                FileAttributes attributes = File.GetAttributes(ancestor.FullName);
                if ((attributes & FileAttributes.ReparsePoint) != 0 ||
                    (attributes & FileAttributes.Directory) == 0)
                    throw new IOException("Profile storage is not a regular directory.");
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }
        }

        var names = new SortedSet<string>(StringComparer.Ordinal) { "default" };
        int examined = 0;
        try
        {
            foreach (string path in Directory.EnumerateFileSystemEntries(directory))
            {
                // Bound enumeration even when the directory contains unrelated entries.
                if (++examined > 1024) throw new IOException("Too many profile directory entries.");
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.Directory) == 0 ||
                    (attributes & FileAttributes.ReparsePoint) != 0) continue;
                string name = Path.GetFileName(path);
                if (!name.StartsWith("profile-", StringComparison.OrdinalIgnoreCase)) continue;
                string normalized;
                try { normalized = Normalize(name[8..]); }
                catch (ArgumentException) { continue; }
                // Only list canonical directory names on case-sensitive filesystems.
                if (!string.Equals(name, "profile-" + normalized,
                    OperatingSystem.IsWindows() ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal)) continue;
                names.Add(normalized);
            }
        }
        catch (DirectoryNotFoundException) when (!Directory.Exists(directory)) { }
        return DefaultProfilePrefix.Concat(names.Where(name => name != "default")).ToArray();
    }

    internal static string CurrentOwner()
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows identity is required.");
        return WindowsOwner();
    }

    [SupportedOSPlatform("windows")]
    private static string WindowsOwner()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User?.Value ?? throw new UnauthorizedAccessException("Windows identity unavailable.");
    }
}

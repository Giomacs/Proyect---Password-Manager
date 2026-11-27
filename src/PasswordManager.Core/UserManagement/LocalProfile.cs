using System.Runtime.Versioning;
using System.Security.Principal;

namespace PasswordManager.Core.UserManagement;

/// <summary>Local profile names are identifiers, never caller-supplied paths.</summary>
public static class LocalProfile
{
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

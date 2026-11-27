using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace PasswordManager.Core.Storage;

/// <summary>Restricts the application directory, not the user's entire profile.</summary>
internal static class VaultFilePermissions
{
    internal static void HardenDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) HardenDirectoryWindows(path);
    }
    internal static void HardenFile(string path)
    {
        if (OperatingSystem.IsWindows()) HardenFileWindows(path);
    }
    internal static void VerifyDirectory(string path)
    {
        if (OperatingSystem.IsWindows()) VerifyWindows(new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access), true);
    }
    internal static void VerifyFile(string path)
    {
        if (OperatingSystem.IsWindows()) VerifyWindows(new FileInfo(path).GetAccessControl(AccessControlSections.Access), false);
    }

    internal static void VerifyFile(FileStream stream)
    {
        if (OperatingSystem.IsWindows()) VerifyWindows(stream.GetAccessControl(), false);
    }

    [SupportedOSPlatform("windows")]
    private static SecurityIdentifier CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User ?? throw new UnauthorizedAccessException("Windows identity unavailable.");
    }

    [SupportedOSPlatform("windows")]
    private static void Configure(FileSystemSecurity security, bool directory)
    {
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inheritance = directory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None;
        foreach (var sid in new[] { CurrentUser(), new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null) })
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                inheritance, PropagationFlags.None, AccessControlType.Allow));
    }

    [SupportedOSPlatform("windows")]
    private static void HardenDirectoryWindows(string path)
    {
        var security = new DirectorySecurity();
        Configure(security, true);
        new DirectoryInfo(path).SetAccessControl(security);
        VerifyDirectory(path);
    }

    [SupportedOSPlatform("windows")]
    private static void HardenFileWindows(string path)
    {
        var security = new FileSecurity();
        Configure(security, false);
        new FileInfo(path).SetAccessControl(security);
        VerifyFile(path);
    }

    [SupportedOSPlatform("windows")]
    private static void VerifyWindows(FileSystemSecurity security, bool directory)
    {
        var owner = CurrentUser();
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        bool userFull = false, systemFull = false;
        if (!security.AreAccessRulesProtected) throw new UnauthorizedAccessException("Vault permissions changed.");
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                (!rule.IdentityReference.Equals(owner) && !rule.IdentityReference.Equals(system)) ||
                rule.PropagationFlags != PropagationFlags.None ||
                (directory && rule.InheritanceFlags != (InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit)))
                throw new UnauthorizedAccessException("Vault permissions changed.");
            if ((rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl) continue;
            userFull |= rule.IdentityReference.Equals(owner);
            systemFull |= rule.IdentityReference.Equals(system);
        }
        if (!userFull || !systemFull) throw new UnauthorizedAccessException("Vault permissions changed.");
    }
}

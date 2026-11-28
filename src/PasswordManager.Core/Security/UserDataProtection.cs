using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PasswordManager.Core.Security;

/// <summary>DPAPI current-user protection. No machine-wide or plaintext fallback.</summary>
internal static partial class UserDataProtection
{
    internal static byte[] Protect(byte[] data, byte[] entropy) => Transform(data, entropy, true);
    internal static byte[] Unprotect(byte[] data, byte[] entropy) => Transform(data, entropy, false);

    private static byte[] Transform(byte[] data, byte[] entropy, bool protect)
    {
        if (!OperatingSystem.IsWindows()) throw new PlatformNotSupportedException("Windows data protection is required.");
        GCHandle input = default, extra = default;
        Blob output = default;
        try
        {
            input = GCHandle.Alloc(data, GCHandleType.Pinned);
            extra = GCHandle.Alloc(entropy, GCHandleType.Pinned);
            var source = new Blob { Size = data.Length, Data = input.AddrOfPinnedObject() };
            var context = new Blob { Size = entropy.Length, Data = extra.AddrOfPinnedObject() };
            const uint NoUi = 1;
            bool ok = protect ? CryptProtectData(ref source, null, ref context, IntPtr.Zero, IntPtr.Zero, NoUi, out output)
                : CryptUnprotectData(ref source, IntPtr.Zero, ref context, IntPtr.Zero, IntPtr.Zero, NoUi, out output);
            if (!ok || output.Size is < 1 or > 4096 || output.Data == IntPtr.Zero)
                throw new CryptographicException("Authentication state protection failed.");
            byte[] result = new byte[output.Size];
            Marshal.Copy(output.Data, result, 0, result.Length);
            return result;
        }
        finally
        {
            if (output.Data != IntPtr.Zero)
            {
                // The DPAPI output contains only bounded authentication metadata, never a password/key.
                if (output.Size is > 0 and <= 4096)
                    for (int i = 0; i < output.Size; i++) Marshal.WriteByte(output.Data, i, 0);
                _ = LocalFree(output.Data);
            }
            if (extra.IsAllocated) extra.Free();
            if (input.IsAllocated) input.Free();
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Blob { internal int Size; internal IntPtr Data; }
    [LibraryImport("crypt32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptProtectData(ref Blob input, string? description, ref Blob entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptUnprotectData(ref Blob input, IntPtr description, ref Blob entropy,
        IntPtr reserved, IntPtr prompt, uint flags, out Blob output);
    [LibraryImport("kernel32.dll")]
    private static partial IntPtr LocalFree(IntPtr memory);
}

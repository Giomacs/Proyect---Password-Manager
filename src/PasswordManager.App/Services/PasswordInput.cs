using System.Runtime.InteropServices;
using System.Security;
using System.Windows.Controls;
using PasswordManager.Core.Security;

namespace PasswordManager.App.Services;

internal static class PasswordInput
{
    internal static SensitiveCharBuffer Take(PasswordBox box)
    {
        using SecureString secure = box.SecurePassword;
        IntPtr native = IntPtr.Zero;
        SensitiveCharBuffer? buffer = null;
        try
        {
            buffer = new SensitiveCharBuffer(secure.Length);
            native = Marshal.SecureStringToGlobalAllocUnicode(secure);
            for (int i = 0; i < secure.Length; i++)
                buffer.Span[i] = unchecked((char)Marshal.ReadInt16(native, i * sizeof(char)));
            SensitiveCharBuffer result = buffer;
            buffer = null;
            return result;
        }
        finally
        {
            if (native != IntPtr.Zero)
            {
                // Erase the full length, even if an input contained NUL.
                for (int i = 0; i < secure.Length; i++)
                    Marshal.WriteInt16(native, i * sizeof(char), 0);
                Marshal.ZeroFreeGlobalAllocUnicode(native);
            }
            buffer?.Dispose();
            box.Clear();
        }
    }
}

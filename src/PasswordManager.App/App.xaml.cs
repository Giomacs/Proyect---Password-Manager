using System.Windows;
using PasswordManager.Core.UserManagement;

namespace PasswordManager.App;

public partial class App : Application
{
    internal static string ProfileName { get; private set; } = "default";

    protected override void OnStartup(StartupEventArgs e)
    {
        try
        {
            if (e.Args.Length != 0)
            {
                if (e.Args.Length != 2 || e.Args[0] != "--profile")
                    throw new ArgumentException("Use --profile NAME.");
                ProfileName = LocalProfile.Normalize(e.Args[1]);
            }
        }
        catch (ArgumentException)
        {
            MessageBox.Show("Invalid profile. Use --profile NAME with 1 to 32 ASCII letters, digits, hyphens or underscores.",
                "Secure Password Manager", MessageBoxButton.OK, MessageBoxImage.Warning);
            Shutdown(1);
            return;
        }
        base.OnStartup(e);
    }
}

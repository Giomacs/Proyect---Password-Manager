using System.Windows;
using System.Windows.Input;
using PasswordManager.App.Controls;
using PasswordManager.Core.Auditing;
using PasswordManager.Core.UserManagement;

namespace PasswordManager.App;

public partial class ProfileSelectionWindow : Window
{
    internal string? SelectedProfile { get; private set; }

    internal ProfileSelectionWindow(string currentProfile)
    {
        InitializeComponent();
        UndoSuppression.Install(this);
        try
        {
            ProfilesList.ItemsSource = LocalProfile.GetAvailableProfiles();
            ProfilesList.SelectedItem = currentProfile;
            if (ProfilesList.SelectedIndex < 0) ProfilesList.SelectedIndex = 0;
        }
        catch (Exception ex) when (SecurityErrorPolicy.IsExpected(ex))
        {
            ProfilesList.IsEnabled = false;
            OpenProfileButton.IsEnabled = false;
            NamedProfileButton.IsEnabled = false;
            ProfileNameBox.IsEnabled = false;
            ShowError("Local profile locations cannot be read safely. Close this window and check the application storage.");
        }
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (UndoSuppression.IsBlockedShortcut(e)) { e.Handled = true; return; }
        base.OnPreviewKeyDown(e);
    }

    private void OpenProfile_Click(object sender, RoutedEventArgs e)
    {
        if (ProfilesList.SelectedItem is string name) SelectProfile(name);
        else ShowError("Select a local profile first.");
    }

    private void NamedProfile_Click(object sender, RoutedEventArgs e) => SelectProfile(ProfileNameBox.Text);

    private void SelectProfile(string name)
    {
        try { SelectedProfile = LocalProfile.Normalize(name); }
        catch (ArgumentException)
        {
            ShowError("Invalid profile name. Use 1 to 32 ASCII letters, digits, hyphens or underscores; start with a letter or digit.");
            return;
        }
        ProfileNameBox.Clear();
        DialogResult = true;
    }

    private void ShowError(string message)
    {
        ProfileErrorText.Text = message;
        ProfileErrorText.Visibility = Visibility.Visible;
    }
}

using PasswordManager.Core.Auditing;
using System.Windows;
using System.Windows.Input;
using PasswordManager.App.Controls;
using PasswordManager.App.Services;
using PasswordManager.Core.Security;
using PasswordManager.Core.Models;
using PasswordManager.Core.Validation;

namespace PasswordManager.App;

/// <summary>
/// Transient credential form. Never displays the Password as normal text.
/// TextBox undo history and Ctrl+Z/Ctrl+Y are disabled.
/// </summary>
public partial class CredentialEditorWindow : Window
{
    private readonly Action _userActivity;
    private readonly bool _editing;
    private readonly Action _validationFailure;

    public CredentialInput? Result { get; private set; }
    internal SensitiveCharBuffer? ResultPassword { get; private set; }
    internal bool KeepExistingPassword { get; private set; }

    public CredentialEditorWindow(CredentialInput? existing, Action userActivity, Action validationFailure)
    {
        InitializeComponent();
        _userActivity = userActivity ?? throw new ArgumentNullException(nameof(userActivity));
        _validationFailure = validationFailure ?? throw new ArgumentNullException(nameof(validationFailure));
        UndoSuppression.Install(this);
        Loaded += (_, _) => TitleField.Focus();

        _editing = existing is not null;
        if (existing is not null)
        {
            EditorHeading.Text = "Edit credential";
            TitleField.Text = existing.Title ?? string.Empty;
            UsernameField.Text = existing.Username ?? string.Empty;
            PasswordLabel.Text = "PASSWORD (leave blank to keep current password)";
            UrlField.Text = existing.Url ?? string.Empty;
            NotesField.Text = existing.Notes ?? string.Empty;
        }
        else
        {
            EditorHeading.Text = "Add credential";
        }
    }

    private void Save_Click(object sender, RoutedEventArgs e)
    {
        SensitiveCharBuffer? secret = null;
        try
        {
            secret = PasswordInput.Take(SecretField);
            var input = new CredentialInput
            {
                Title = TitleField.Text,
                Username = UsernameField.Text,
                Url = UrlField.Text,
                Notes = NotesField.Text
            };

            bool keep = _editing && secret.Span.IsEmpty;
            ValidationResult validation = CredentialValidator.Validate(input, secret.Span, keep);
            if (!validation.IsValid)
            {
                _validationFailure();
                // Only fixed field names and messages, never rejected input.
                EditorErrorText.Text = string.Join("\n", validation.Issues.Select(issue => issue.Field switch
                {
                    "title" => "Title: enter 1 to 128 valid characters.",
                    "username" => "Username: enter up to 256 valid characters.",
                    "url" => "Website: use an HTTP(S) URL or a domain, without embedded credentials.",
                    "notes" => "Notes: enter up to 16384 valid characters.",
                    "password" => "Password: re-enter a valid password if replacing it (1 to 4096 characters).",
                    _ => "Invalid credential input."
                }).Distinct());
                EditorErrorText.Visibility = Visibility.Visible;
                return;
            }

            ForgetResult();
            Result = input;
            ResultPassword = secret;
            KeepExistingPassword = keep;
            secret = null;
            DialogResult = true;
        }
        catch (Exception ex) when (SecurityErrorPolicy.IsExpected(ex))
        {
            _validationFailure();
            ForgetResult();
            EditorErrorText.Text = "Unable to accept credential input. Re-enter the password.";
            EditorErrorText.Visibility = Visibility.Visible;
        }
        finally { secret?.Dispose(); }
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        ForgetResult();
        DialogResult = false;
    }

    public void CancelAndClose()
    {
        if (!IsVisible) return;
        ForgetResult();
        // Not a successful save; the caller will discard this dialog.
        DialogResult = false;
    }

    public void ForgetResult()
    {
        ResultPassword?.Dispose();
        ResultPassword = null;
        Result = null;
        KeepExistingPassword = false;
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (UndoSuppression.IsBlockedShortcut(e))
        {
            e.Handled = true;
            return;
        }
        _userActivity();
        base.OnPreviewKeyDown(e);
    }

    protected override void OnPreviewMouseDown(MouseButtonEventArgs e)
    {
        _userActivity();
        base.OnPreviewMouseDown(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        // Managed copies of credentials cannot be guaranteed zeroed, but
        // the controls should not keep holding the entered secret.
        SecretField.Clear();
        TitleField.Clear();
        UsernameField.Clear();
        UrlField.Clear();
        NotesField.Clear();
        base.OnClosed(e);
    }
}

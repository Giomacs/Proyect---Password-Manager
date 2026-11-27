using PasswordManager.Core.Auditing;
using System.ComponentModel;
using System.IO;
using System.Security.Cryptography;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Interop;
using PasswordManager.Core.Security;
using System.Windows.Media;
using System.Windows.Threading;
using PasswordManager.App.Controls;
using PasswordManager.App.Services;
using PasswordManager.Core.Models;
using PasswordManager.Core.UserManagement;
using PasswordManager.Core.Validation;

namespace PasswordManager.App;

/// <summary>
/// WPF presentation only. All vault access is mediated by VaultSessionManager.
/// The interface never renders a stored password as cleartext.
/// </summary>
public partial class MainWindow : Window
{
    private enum CredentialViewMode { List, Cards }
    private CredentialViewMode _credentialViewMode = CredentialViewMode.List;

    // Card width is a dependency property so WPF bindings update when the window is resized.
    public static readonly DependencyProperty EntryCardWidthProperty =
        DependencyProperty.Register(nameof(EntryCardWidth), typeof(double), typeof(MainWindow),
            new PropertyMetadata(320.0));

    public double EntryCardWidth
    {
        get => (double)GetValue(EntryCardWidthProperty);
        private set => SetValue(EntryCardWidthProperty, value);
    }

    private VaultSessionManager _session;
    private string _profileName;
    private bool _switchingProfile;
    private bool _closing;
    private readonly PasswordClipboardGuard _clipboard;
    private readonly DispatcherTimer _uiTimer;
    private IReadOnlyList<VaultEntrySummary> _entries = Array.Empty<VaultEntrySummary>();
    private CredentialEditorWindow? _activeEditor;
    private bool _missingVaultWarning;
    private bool _invalidSearch;
    private string _normalTitle;

    public MainWindow()
    {
        InitializeComponent();
        _profileName = App.ProfileName;
        _session = VaultSessionManager.ForProfile(_profileName);
        _normalTitle = "Secure Password Manager - " + _profileName;
        ProfileLabel.Text = "PROFILE: " + _profileName;
        _clipboard = new PasswordClipboardGuard();
        UndoSuppression.Install(this);

        ConfigureEntryView(CredentialViewMode.List);

        _uiTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _uiTimer.Tick += UiTimer_Tick;
        Loaded += (_, _) =>
        {
            UpdateViewFromSession();
            _uiTimer.Start();
        };
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        if (UndoSuppression.IsBlockedShortcut(e))
        {
            e.Handled = true;
            return;
        }

        RegisterActivityIfUnlocked();
        base.OnPreviewKeyDown(e);
    }

    protected override void OnPreviewMouseDown(MouseButtonEventArgs e)
    {
        RegisterActivityIfUnlocked();
        base.OnPreviewMouseDown(e);
    }

    protected override void OnClosing(CancelEventArgs e)
    {
        base.OnClosing(e);
        if (!e.Cancel)
        {
            _closing = true;
            _clipboard.ClearIfStillOwned();
            CreateMasterBox.Clear(); ConfirmMasterBox.Clear(); UnlockMasterBox.Clear();
            ClearAlternativeFields();
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        _uiTimer.Stop();
        _uiTimer.Tick -= UiTimer_Tick;
        if (_activeEditor is not null)
            _activeEditor.CancelAndClose();
        try { _clipboard.Dispose(); }
        finally { _session.Dispose(); base.OnClosed(e); }
    }

    private void UiTimer_Tick(object? sender, EventArgs e)
    {
        UpdateViewFromSession();

        // Refresh the visible countdown every second.
        UpdateAutoLockCountdown();

    }

    private void UpdateAutoLockCountdown()
    {
        // The timer is only visible while the vault is unlocked.
        if (!_session.IsUnlocked)
        {
            AutoLockBadge.Visibility = Visibility.Collapsed;
            return;
        }

        TimeSpan remaining = _session.TimeUntilAutoLock;

        if (remaining <= TimeSpan.Zero)
        {
            AutoLockBadge.Visibility = Visibility.Collapsed;
            UpdateViewFromSession();
            return;
        }

        // Round upward so the countdown doesn't show zero prematurely.
        int totalSeconds = (int)Math.Ceiling(remaining.TotalSeconds);

        int hours = totalSeconds / 3600;
        int minutes = (totalSeconds % 3600) / 60;
        int seconds = totalSeconds % 60;

        AutoLockCountdownText.Text = hours > 0
            ? $"{hours:00}:{minutes:00}:{seconds:00}"
            : $"{minutes:00}:{seconds:00}";

        AutoLockBadge.Visibility = Visibility.Visible;
    }

    private void RegisterActivityIfUnlocked()
    {
        // The background inactivity timer may lock the session between
        // IsUnlocked and RegisterUserActivity. Treat that as a normal lock,
        // not as an unhandled UI exception.
        try
        {
            if (_session.IsUnlocked)
                _session.RegisterUserActivity();
        }
        catch (InvalidOperationException)
        {
            UpdateViewFromSession();
        }
    }

    private void UpdateViewFromSession()
    {
        bool auditHealthy = _session.AuditHealthy;
        Title = auditHealthy ? _normalTitle : _normalTitle + " [Security log unavailable]";
        AuditWarning.Visibility = auditHealthy ? Visibility.Collapsed : Visibility.Visible;
        bool unlocked = _session.IsUnlocked;
        SwitchProfileButton.IsEnabled = !unlocked && !_switchingProfile;
        if (unlocked)
        {
            if (VaultView.Visibility != Visibility.Visible)
                ShowVault();
            return;
        }

        bool wasInVault = VaultView.Visibility == Visibility.Visible;
        if (wasInVault)
        {
            VaultView.Visibility = Visibility.Collapsed;
            // The lock can happen on a background Core timer, including
            // while the modal editor is open. Clear sensitive UI state.
            _activeEditor?.CancelAndClose();
            _clipboard.ClearIfStillOwned();
            EntryList.ItemsSource = null;
            _entries = Array.Empty<VaultEntrySummary>();
            SearchBox.Clear();
            CountText.Text = "0 entries";
            _invalidSearch = false;
            VaultStatusText.Text = string.Empty;
            UnlockMasterBox.Clear();
        }

        VaultView.Visibility = Visibility.Collapsed;
        AutoLockBadge.Visibility = Visibility.Collapsed;
        if (!_session.CanCreateVault)
        {
            CreateView.Visibility = Visibility.Collapsed;
            bool enteringUnlock = UnlockView.Visibility != Visibility.Visible;
            UnlockView.Visibility = Visibility.Visible;
            if (!_session.VaultExists)
            {
                _missingVaultWarning = true;
                UnlockMasterBox.Clear();
                UnlockErrorText.Text = "The vault file is missing or inaccessible. Close the application and restore your encrypted backup.";
                UnlockErrorText.Visibility = Visibility.Visible;
            }
            else if (enteringUnlock || _missingVaultWarning)
            {
                _missingVaultWarning = false;
                bool integrityFailure = _session.LastLockReason is VaultLockReason.IntegrityFailure or VaultLockReason.StorageFailure;
                UnlockErrorText.Text = "The vault was locked because its integrity could not be verified. Check the encrypted vault before unlocking again.";
                UnlockErrorText.Visibility = integrityFailure ? Visibility.Visible : Visibility.Collapsed;
                UnlockMasterBox.Focus();
            }
            UpdateRetryDisplay();
        }
        else
        {
            UnlockView.Visibility = Visibility.Collapsed;
            CreateView.Visibility = Visibility.Visible;
            if (wasInVault) CreateMasterBox.Clear();
        }
    }

    private void SwitchProfile_Click(object sender, RoutedEventArgs e)
    {
        // The Core session must be locked before a profile can be changed.
        // Disabling the button is only a UI convenience; check again here.
        if (_closing || _switchingProfile || _session.IsUnlocked || _activeEditor is not null) return;
        _switchingProfile = true;
        SwitchProfileButton.IsEnabled = false;
        _uiTimer.Stop();
        try
        {
            ClearProfileUi();
            var selector = new ProfileSelectionWindow(_profileName) { Owner = this };
            if (selector.ShowDialog() != true || _closing || selector.SelectedProfile is not string selected ||
                StringComparer.Ordinal.Equals(selected, _profileName)) return;

            // Construct a locked candidate first. No credential or key is carried
            // from one profile to the next, and no existing vault is overwritten.
            if (_session.IsUnlocked) return;
            VaultSessionManager next = VaultSessionManager.ForProfile(selected);
            try { _session.Dispose(); }
            catch (Exception ex) { next.Dispose(); throw new Exception("Profile session cleanup failed.", ex); }
            _session = next;
            _profileName = selected;
            _normalTitle = "Secure Password Manager - " + _profileName;
            ProfileLabel.Text = "PROFILE: " + _profileName;
            _missingVaultWarning = false;
            TimeoutBox.SelectedIndex = 1; // new session uses the five-minute default
            ConfigureEntryView(CredentialViewMode.List);
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            // Avoid exception text, paths or credential information in the UI.
            MessageBox.Show(this, "Unable to select the local profile. Check the profile storage and try again.",
                "Secure Password Manager", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        finally
        {
            _switchingProfile = false;
            if (!_closing)
            {
                UpdateViewFromSession();
                _uiTimer.Start();
            }
        }
    }

    private void ClearProfileUi()
    {
        // Hide the old view before clearing controls that raise change events.
        VaultView.Visibility = Visibility.Collapsed;
        CreateView.Visibility = Visibility.Collapsed;
        UnlockView.Visibility = Visibility.Collapsed;
        AutoLockBadge.Visibility = Visibility.Collapsed;
        _clipboard.ClearIfStillOwned(); // keeps its retry timer if the clipboard is busy
        CreateMasterBox.Clear(); ConfirmMasterBox.Clear(); UnlockMasterBox.Clear();
        ClearAlternativeFields();
        EntryList.ItemsSource = null;
        _entries = Array.Empty<VaultEntrySummary>();
        EntryList.SelectedItem = null;
        SearchBox.Clear();
        _invalidSearch = false;
        CountText.Text = "0 entries";
        CreateErrorText.Text = string.Empty;
        CreateErrorText.Visibility = Visibility.Collapsed;
        UnlockErrorText.Text = string.Empty;
        UnlockErrorText.Visibility = Visibility.Collapsed;
        RetryText.Text = string.Empty;
        VaultStatusText.Text = string.Empty;
        UpdateSelectionButtons();
    }

    private void ShowVault()
    {
        CreateMasterBox.Clear();
        ConfirmMasterBox.Clear();
        ClearAlternativeFields();
        UnlockMasterBox.Clear();
        CreateErrorText.Visibility = Visibility.Collapsed;
        UnlockErrorText.Visibility = Visibility.Collapsed;
        CreateView.Visibility = Visibility.Collapsed;
        UnlockView.Visibility = Visibility.Collapsed;
        VaultView.Visibility = Visibility.Visible;
        RefreshEntries();
        UpdateAutoLockCountdown();
        if (_session.IsUnlocked)
            SetVaultStatus("Vault unlocked. Passwords are masked and can be copied on request.");
    }

    private void CreateVault_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using SensitiveCharBuffer master = PasswordInput.Take(CreateMasterBox);
            using SensitiveCharBuffer confirmation = PasswordInput.Take(ConfirmMasterBox);
            if (!master.Span.SequenceEqual(confirmation.Span))
            {
                _session.ReportValidationFailure();
                ShowCreateError("The master passwords do not match.");
                return;
            }
            confirmation.Dispose();
            if (!CredentialValidator.ValidateNewMasterPassword(master.Span).IsValid)
            {
                _session.ReportValidationFailure();
                ShowCreateError("Choose 12 to 1024 valid characters; a master password cannot be all whitespace.");
                return;
            }
            if (CreateAlternative.IsExpanded)
            {
                using SensitiveCharBuffer alternative = PasswordInput.Take(CreateDuressBox);
                using SensitiveCharBuffer confirmAlternative = PasswordInput.Take(ConfirmDuressBox);
                if (!ValidAlternative(master.Span, alternative.Span, confirmAlternative.Span))
                {
                    _session.ReportValidationFailure();
                    ShowCreateError("Choose a different valid alternative password and confirm it.");
                    return;
                }
                confirmAlternative.Dispose();
                _session.CreateVault(master.Span, alternative.Span);
            }
            else _session.CreateVault(master.Span);
            master.Dispose();
            UpdateViewFromSession();
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            ShowCreateError("Could not create the vault. Check permissions and available disk space.");
        }
        finally { CreateDuressBox.Clear(); ConfirmDuressBox.Clear(); }
    }

    private static bool ValidAlternative(ReadOnlySpan<char> master, ReadOnlySpan<char> alternative, ReadOnlySpan<char> confirmation)
        => CredentialValidator.ValidateNewMasterPassword(alternative).IsValid &&
            !master.SequenceEqual(alternative) && alternative.SequenceEqual(confirmation);

    private void AlternativeFields_Collapsed(object sender, RoutedEventArgs e)
    {
        if (ReferenceEquals(sender, CreateAlternative)) { CreateDuressBox?.Clear(); ConfirmDuressBox?.Clear(); }
        if (ReferenceEquals(sender, ExistingAlternative)) { ExistingDuressBox?.Clear(); ExistingConfirmDuressBox?.Clear(); }
    }

    private void ClearAlternativeFields()
    {
        CreateDuressBox.Clear(); ConfirmDuressBox.Clear();
        ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear();
        CreateAlternative.IsExpanded = false; ExistingAlternative.IsExpanded = false;
    }

    private void ConfigureAlternative_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using SensitiveCharBuffer master = PasswordInput.Take(UnlockMasterBox);
            using SensitiveCharBuffer alternative = PasswordInput.Take(ExistingDuressBox);
            using SensitiveCharBuffer confirmation = PasswordInput.Take(ExistingConfirmDuressBox);
            if (!ValidAlternative(master.Span, alternative.Span, confirmation.Span))
            { _session.ReportValidationFailure(); throw new ArgumentException("Invalid alternative password."); }
            confirmation.Dispose();
            _session.ConfigureAlternative(master.Span, alternative.Span);
            master.Dispose(); alternative.Dispose();
            UpdateViewFromSession();
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            UnlockErrorText.Text = "Unable to configure the vault. Check the passwords, authentication delay and vault files.";
            UnlockErrorText.Visibility = Visibility.Visible;
            UpdateRetryDisplay();
        }
        finally { ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear(); }
    }

    private void UnlockVault_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            using SensitiveCharBuffer password = PasswordInput.Take(UnlockMasterBox);
            _session.Unlock(password.Span);
            password.Dispose();
            UpdateViewFromSession();
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            UnlockErrorText.Text = "Unable to unlock. The master password or vault may be invalid.";
            UnlockErrorText.Visibility = Visibility.Visible;
            UpdateRetryDisplay();
        }
        finally { ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear(); }
    }

    private void UnlockMasterBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter && UnlockButton.IsEnabled)
        {
            e.Handled = true;
            UnlockVault_Click(sender, e);
        }
    }

    private void UpdateRetryDisplay()
    {
        bool available = _session.VaultExists;
        if (!available)
        {
            UnlockMasterBox.IsEnabled = false;
            UnlockButton.IsEnabled = false;
            ExistingAlternative.IsEnabled = false;
            ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear();
            RetryText.Text = string.Empty;
            return;
        }
        try
        {
            TimeSpan retry = _session.UnlockRetryAfter;
            bool blocked = retry > TimeSpan.Zero;
            UnlockMasterBox.IsEnabled = !blocked;
            UnlockButton.IsEnabled = !blocked;
            ExistingAlternative.IsEnabled = !blocked;
            if (blocked) { UnlockMasterBox.Clear(); ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear(); }
            RetryText.Text = blocked ? FormatRetry(retry) : string.Empty;
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            UnlockMasterBox.Clear();
            UnlockMasterBox.IsEnabled = false;
            UnlockButton.IsEnabled = false;
            ExistingAlternative.IsEnabled = false;
            ExistingDuressBox.Clear(); ExistingConfirmDuressBox.Clear();
            RetryText.Text = "Authentication state is unavailable or invalid. Access is disabled. Restore a matching trusted backup with the app closed.";
        }
    }

    private static string FormatRetry(TimeSpan retry)
    {
        TimeSpan rounded = TimeSpan.FromSeconds(Math.Ceiling(retry.TotalSeconds));
        if (rounded.TotalDays >= 1)
            return $"Try again in {rounded.Days} day(s), {rounded.Hours:00}:{rounded.Minutes:00}:{rounded.Seconds:00}.";
        if (rounded.TotalMinutes >= 1)
            return $"Try again in {rounded.Hours:00}:{rounded.Minutes:00}:{rounded.Seconds:00}.";
        return $"Try again in {rounded.TotalSeconds:0} second(s).";
    }

    private void ShowCreateError(string message)
    {
        CreateErrorText.Text = message;
        CreateErrorText.Visibility = Visibility.Visible;
    }

    private void LockVault_Click(object sender, RoutedEventArgs e)
    {
        _session.Lock();
        UpdateViewFromSession();
    }

    private void TimeoutBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        // SelectedIndex is set by XAML during InitializeComponent, before
        // the Core session exists; the initial value already matches 5 min.
        if (!IsLoaded || !_session.IsUnlocked)
            return;
        if (TimeoutBox.SelectedItem is not ComboBoxItem item ||
            !int.TryParse(item.Tag?.ToString(), out int minutes))
            return;

        try
        {
            _session.SetInactivityTimeout(TimeSpan.FromMinutes(minutes));
            UpdateAutoLockCountdown();
            SetVaultStatus($"Automatic lock set to {minutes} minute(s).");
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            UpdateViewFromSession();
        }
    }

    private void RefreshEntries()
    {
        try
        {
            _entries = _session.ListEntries();
            CountText.Text = _entries.Count == 1 ? "1 entry" : $"{_entries.Count} entries";
            ApplySearchFilter();
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            // Never leave stale credential details visible after a read failure.
            EntryList.ItemsSource = null;
            _entries = Array.Empty<VaultEntrySummary>();
            // Preserve the Core integrity-failure reason if it already locked.
            if (_session.IsUnlocked) _session.Lock();
            UpdateViewFromSession();
        }
    }

    private void ListView_Click(object sender, RoutedEventArgs e)
        => ConfigureEntryView(CredentialViewMode.List);

    private void CardsView_Click(object sender, RoutedEventArgs e)
        => ConfigureEntryView(CredentialViewMode.Cards);

    private void ConfigureEntryView(CredentialViewMode mode)
    {
        // The same ListBox is used in both modes. Selection, searching,
        // authorization checks, and password-free summaries are unchanged.
        Guid? selectedId = SelectedEntry?.Id;
        _credentialViewMode = mode;

        EntryList.ItemTemplate = (DataTemplate)FindResource(
            mode == CredentialViewMode.List ? "CredentialRowTemplate" : "CredentialCardTemplate");
        EntryList.ItemsPanel = (ItemsPanelTemplate)FindResource(
            mode == CredentialViewMode.List ? "CredentialListPanel" : "CredentialCardPanel");

        if (mode == CredentialViewMode.Cards)
            UpdateEntryCardWidth();

        if (selectedId.HasValue)
            EntryList.SelectedItem = EntryList.Items.OfType<VaultEntrySummary>()
                .FirstOrDefault(entry => entry.Id == selectedId.Value);

        // Give the active view a light green highlight.
        var activeBackground = (Brush)FindResource("AccentPaleBrush");
        var activeBorder = (Brush)FindResource("AccentBrush");
        var inactiveBorder = (Brush)FindResource("LineBrush");
        ListViewButton.Background = mode == CredentialViewMode.List ? activeBackground : Brushes.White;
        ListViewButton.BorderBrush = mode == CredentialViewMode.List ? activeBorder : inactiveBorder;
        CardsViewButton.Background = mode == CredentialViewMode.Cards ? activeBackground : Brushes.White;
        CardsViewButton.BorderBrush = mode == CredentialViewMode.Cards ? activeBorder : inactiveBorder;

        UpdateSelectionButtons();
    }

    private void EntryList_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (_credentialViewMode == CredentialViewMode.Cards)
            UpdateEntryCardWidth();
    }

    private void UpdateEntryCardWidth()
    {
        // Reserve room for a scrollbar so cards never cause horizontal scrolling.
        double available = EntryList.ActualWidth - SystemParameters.VerticalScrollBarWidth - 12;
        if (available <= 0)
            return;

        const double minimumCardWidth = 290;
        const double cardGap = 12;
        int columns = Math.Clamp((int)Math.Floor((available + cardGap) /
                             (minimumCardWidth + cardGap)), 1, 3);
        EntryCardWidth = Math.Max(190, Math.Floor(available / columns) - cardGap - 8);
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (!IsLoaded || VaultView.Visibility != Visibility.Visible)
            return;
        ApplySearchFilter();
    }

    private void ApplySearchFilter()
    {
        string query = SearchBox.Text;
        if (!CredentialValidator.ValidateSearch(query).IsValid)
        {
            if (!_invalidSearch) _session.ReportValidationFailure();
            _invalidSearch = true;
            EntryList.ItemsSource = Array.Empty<VaultEntrySummary>();
            UpdateSelectionButtons();
            SetVaultStatus("Invalid search text. Remove unsupported characters.", isError: true);
            return;
        }
        _invalidSearch = false;
        IReadOnlyList<VaultEntrySummary> visible = string.IsNullOrWhiteSpace(query)
            ? _entries
            : _entries.Where(item =>
                item.Title.Contains(query, StringComparison.OrdinalIgnoreCase) ||
                (item.Username?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false) ||
                (item.Url?.Contains(query, StringComparison.OrdinalIgnoreCase) ?? false))
                .ToArray();

        EntryList.ItemsSource = visible;
        UpdateSelectionButtons();
    }

    private void EntryList_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (IsLoaded) UpdateSelectionButtons();
    }

    private void UpdateSelectionButtons()
    {
        bool selected = EntryList.SelectedItem is VaultEntrySummary;
        EditButton.IsEnabled = selected;
        CopyButton.IsEnabled = selected;
        DeleteButton.IsEnabled = selected;
    }

    private VaultEntrySummary? SelectedEntry => EntryList.SelectedItem as VaultEntrySummary;

    private void AddEntry_Click(object sender, RoutedEventArgs e)
        => OpenEditor(null);

    private void EditEntry_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is { } entry)
            OpenEditor(entry.Id);
    }

    private void OpenEditor(Guid? editId)
    {
        if (!_session.IsUnlocked)
        {
            UpdateViewFromSession();
            return;
        }

        CredentialInput? original;
        try
        {
            original = editId.HasValue ? _session.GetCredentialMetadata(editId.Value) : null;
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            SetVaultStatus("Unable to open the selected credential.", isError: true);
            UpdateViewFromSession();
            return;
        }

        var editor = new CredentialEditorWindow(original, RegisterActivityIfUnlocked, _session.ReportValidationFailure)
        {
            Owner = this
        };
        _activeEditor = editor;
        original = null; // Do not retain a second reference across the modal session.
        try
        {
            bool? accepted = editor.ShowDialog();
            if (accepted != true || editor.Result is not { } input || editor.ResultPassword is not { } password)
                return;

            // The background timeout can fire while a dialog is open. The
            // Core session remains authoritative even if the UI is stale.
            if (!_session.IsUnlocked)
            {
                UpdateViewFromSession();
                return;
            }

            if (editId.HasValue)
            {
                if (!_session.UpdateCredential(editId.Value, input, password.Span, editor.KeepExistingPassword))
                {
                    SetVaultStatus("That entry no longer exists.", isError: true);
                    return;
                }
            }
            else
            {
                _session.AddCredential(input, password.Span);
            }
            editor.ForgetResult();
            RefreshEntries();
            SetVaultStatus("Credential saved to the encrypted vault.");
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            SetVaultStatus("Unable to confirm the credential save. Check the vault after unlocking again.", isError: true);
            UpdateViewFromSession();
        }
        finally
        {
            editor.ForgetResult();
            _activeEditor = null;
        }
    }

    private void DeleteEntry_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { } entry) return;
        MessageBoxResult confirmation = MessageBox.Show(this,
            "Delete the selected credential permanently?", "Confirm deletion",
            MessageBoxButton.YesNo, MessageBoxImage.Warning, MessageBoxResult.No);
        if (confirmation != MessageBoxResult.Yes) return;

        try
        {
            if (_session.DeleteCredential(entry.Id))
            {
                RefreshEntries();
                SetVaultStatus("Credential deleted from the encrypted vault.");
            }
            else
            {
                SetVaultStatus("The selected entry no longer exists.", isError: true);
            }
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            SetVaultStatus("Unable to delete the selected credential.", isError: true);
            UpdateViewFromSession();
        }
    }

    private void CopyPassword_Click(object sender, RoutedEventArgs e)
    {
        if (SelectedEntry is not { } entry) return;
        try
        {
            _session.UsePassword(entry.Id, password =>
                _clipboard.CopyPassword(password, new WindowInteropHelper(this).Handle));
            SetVaultStatus("Password copied. The application will try to clear it in 10 seconds.");
        }
        catch (Exception ex) when (IsExpectedUiError(ex))
        {
            SetVaultStatus("Unable to copy the password.", isError: true);
            UpdateViewFromSession();
        }
    }

    private void SetVaultStatus(string message, bool isError = false)
    {
        VaultStatusText.Text = message;
        VaultStatusText.Foreground = (Brush)FindResource(isError ? "ErrorBrush" : "MutedBrush");
    }

    // Fatal UI errors must not return to a potentially inconsistent unlocked view.
    internal void EmergencyLock()
    {
        try { _session.Lock(); } catch (Exception) { }
        try { _clipboard.ClearIfStillOwned(); } catch (Exception) { }
        try { _activeEditor?.CancelAndClose(); } catch (Exception) { }
        try { EntryList.ItemsSource = null; _entries = Array.Empty<VaultEntrySummary>(); VaultView.Visibility = Visibility.Collapsed; } catch (Exception) { }
        try { _session.ReportUnexpectedFailure(); } catch (Exception) { }
    }

    private static bool IsExpectedUiError(Exception error) => SecurityErrorPolicy.IsExpected(error);
}

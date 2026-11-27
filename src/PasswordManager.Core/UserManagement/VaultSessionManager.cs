using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;

namespace PasswordManager.Core.UserManagement;

/// <summary>
/// Single-user offline session boundary for the WPF application.
/// Does not expose UnlockedVault or raw encryption keys to callers.
/// All credential operations are checked while holding the session lock.
/// </summary>
public sealed class VaultSessionManager : IDisposable
{
    public static readonly TimeSpan DefaultInactivityTimeout = TimeSpan.FromMinutes(5);
    public static readonly TimeSpan MaximumInactivityTimeout = TimeSpan.FromHours(24);

    private readonly object _gate = new();
    private readonly VaultRepository _repository;
    private readonly ISessionClock _clock;
    private readonly Timer? _timer;
    private readonly bool _watchFileChanges;
    private FileSystemWatcher? _watcher;
    private long _lastIntegrityCheck;
    private static readonly TimeSpan IntegrityCheckInterval = TimeSpan.FromSeconds(5);
    private UnlockedVault? _vault;
    private TimeSpan _inactivityTimeout;
    private long _lastActivity;
    private long _lastFailure;
    private int _failedUnlocks;
    private VaultLockReason _lastLockReason = VaultLockReason.None;
    private bool _disposed;

    /// <summary>
    /// Production session. Uses the fixed per-user vault location and a
    /// background timer that checks inactivity without requiring UI activity.
    /// </summary>
    public VaultSessionManager(TimeSpan? inactivityTimeout = null)
        : this(new VaultRepository(), new StopwatchSessionClock(),
            inactivityTimeout ?? DefaultInactivityTimeout, startBackgroundTimer: true)
    { }

    /// <summary>
    /// Only used by the internal test assembly to inject a temporary vault
    /// repository and a controllable monotonic clock.
    /// </summary>
    internal VaultSessionManager(VaultRepository repository, ISessionClock clock,
        TimeSpan inactivityTimeout, bool startBackgroundTimer, bool watchFileChanges = true)
    {
        _repository = repository ?? throw new ArgumentNullException(nameof(repository));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        ValidateTimeout(inactivityTimeout);
        _inactivityTimeout = inactivityTimeout;
        _watchFileChanges = startBackgroundTimer && watchFileChanges;

        if (startBackgroundTimer)
        {
            // Timers are checks, not activity. Polling never extends the session.
            // Every public credential operation also checks expiry immediately.
            _timer = new Timer(static state => ((VaultSessionManager)state!).OnTimer(),
                this, dueTime: TimeSpan.FromMilliseconds(250),
                period: TimeSpan.FromMilliseconds(250));
        }
    }

    public bool VaultExists
    {
        get { lock (_gate) { EnsureNotDisposed(); return _repository.VaultExists; } }
    }

    public bool CanCreateVault
    {
        get { lock (_gate) { EnsureNotDisposed(); return _repository.CanCreateVault; } }
    }

    public bool IsUnlocked
    {
        get
        {
            lock (_gate)
            {
                EnsureNotDisposed();
                ExpireIfIdle();
                return _vault is not null;
            }
        }
    }

    public VaultLockReason LastLockReason
    {
        get
        {
            lock (_gate)
            {
                EnsureNotDisposed();
                ExpireIfIdle();
                return _lastLockReason;
            }
        }
    }

    public TimeSpan InactivityTimeout
    {
        get { lock (_gate) { EnsureNotDisposed(); return _inactivityTimeout; } }
    }

    public TimeSpan TimeUntilAutoLock
    {
        get
        {
            lock (_gate)
            {
                EnsureNotDisposed();

                // Ensure an expired session is locked.
                ExpireIfIdle();

                if (_vault is null)
                    return TimeSpan.Zero;

                TimeSpan elapsed = _clock.GetElapsedTime(_lastActivity);

                TimeSpan remaining = _inactivityTimeout - elapsed;

                return remaining > TimeSpan.Zero
                    ? remaining
                    : TimeSpan.Zero;
            }
        }
    }

    /// <summary>
    /// UI-only throttle. Does not defend against offline guesses and can be
    /// reset by restarting the process; Argon2id is the offline control.
    /// </summary>
    public TimeSpan UnlockRetryAfter
    {
        get
        {
            lock (_gate)
            {
                EnsureNotDisposed();
                return RemainingUnlockDelay();
            }
        }
    }

    /// <summary>
    /// Creates the first vault and leaves the session unlocked on success.
    /// Does not overwrite a vault that already exists.
    /// </summary>
    public void CreateVault(string masterPassword)
        => CreateVault(masterPassword.AsSpan());

    public void CreateVault(ReadOnlySpan<char> masterPassword)
    {
        lock (_gate)
        {
            RequireLocked();
            // Repository validates the password and performs all KDF/key work.
            UnlockedVault vault = _repository.CreateNew(masterPassword);
            Activate(vault);
        }
    }

    /// <summary>
    /// Unlocks only after successful authenticated unwrap + index validation.
    /// Incorrect master passwords throw CryptographicException and remain locked.
    /// </summary>
    public void Unlock(string masterPassword)
        => Unlock(masterPassword.AsSpan());

    public void Unlock(ReadOnlySpan<char> masterPassword)
    {
        lock (_gate)
        {
            RequireLocked();
            if (RemainingUnlockDelay() > TimeSpan.Zero)
                throw new InvalidOperationException("Unlock is temporarily unavailable.");

            try
            {
                UnlockedVault vault = _repository.Open(masterPassword);
                Activate(vault);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                // A too-short/invalid candidate is also a failed unlock. Do
                // not allow a distinct user-facing error for that condition.
                _failedUnlocks = Math.Min(_failedUnlocks + 1, 10);
                _lastFailure = _clock.GetTimestamp();
                throw new CryptographicException("Unable to unlock the vault.");
            }
        }
    }

    /// <summary>
    /// Releases the session's key material and the vault lock. Idempotent.
    /// No automatic save is required because mutations commit before returning.
    /// </summary>
    public void Lock()
    {
        lock (_gate)
        {
            EnsureNotDisposed();
            if (_vault is not null)
                LockCore(VaultLockReason.Manual);
        }
    }

    public void SetInactivityTimeout(TimeSpan timeout)
    {
        ValidateTimeout(timeout);
        lock (_gate)
        {
            EnsureNotDisposed();
            _inactivityTimeout = timeout;
            ExpireIfIdle();
        }
    }

    /// <summary>
    /// Call only for real, meaningful user input while editing a form.
    /// Do not call from automatic UI refreshes or polling.
    /// </summary>
    public void RegisterUserActivity()
    {
        lock (_gate)
        {
            RequireUnlocked();
            MarkActivity();
        }
    }

    /// <summary>Lists only index metadata; passwords are not returned.</summary>
    public IReadOnlyList<VaultEntrySummary> ListEntries()
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                IReadOnlyList<VaultEntrySummary> result = vault.ListEntries();
                MarkActivity();
                return result;
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
        }
    }

    /// <summary>
    /// Legacy regression-test path for synthetic credentials only.
    /// Production callers use GetCredentialMetadata and UsePassword.
    /// </summary>
    internal CredentialInput GetCredential(Guid id)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                CredentialInput result = vault.GetCredential(id);
                MarkActivity();
                return result;
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
        }
    }

    public CredentialInput GetCredentialMetadata(Guid id)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                CredentialInput result = vault.GetCredentialMetadata(id);
                MarkActivity();
                return result;
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
        }
    }

    public void UsePassword(Guid id, SecretConsumer consumer)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                vault.UsePassword(id, consumer);
                MarkActivity();
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
        }
    }

    /// <summary>
    /// Adds and persists a credential before returning its ID. A save failure
    /// locks the session. A failure before replacement preserves the previous file.
    /// </summary>
    internal Guid AddCredential(CredentialInput input)
        => AddCredential(input, input.Password.AsSpan());

    public Guid AddCredential(CredentialInput input, ReadOnlySpan<char> password)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            Guid id;
            try { id = vault.AddCredential(input, password); }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
            MarkActivity();
            return id;
        }
    }

    internal bool UpdateCredential(Guid id, CredentialInput input)
        => UpdateCredential(id, input, input.Password.AsSpan());

    public bool UpdateCredential(Guid id, CredentialInput input, ReadOnlySpan<char> password,
        bool keepExistingPassword = false)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                if (!vault.UpdateCredential(id, input, password, keepExistingPassword))
                    return false;
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
            MarkActivity();
            return true;
        }
    }

    public bool DeleteCredential(Guid id)
    {
        lock (_gate)
        {
            UnlockedVault vault = RequireUnlocked();
            try
            {
                if (!vault.DeleteCredential(id)) return false;
            }
            catch (Exception ex) when (IsIntegrityError(ex))
            {
                LockCore(VaultLockReason.IntegrityFailure);
                throw;
            }
            MarkActivity();
            return true;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            _timer?.Dispose();
            LockCore(VaultLockReason.Disposed);
        }
        GC.SuppressFinalize(this);
    }

    private void Activate(UnlockedVault vault)
    {
        _vault = vault;
        try
        {
            if (_watchFileChanges) StartWatcher();
            // Closes the gap between authentication and watcher activation.
            vault.VerifyCurrentFile();
            _lastIntegrityCheck = _clock.GetTimestamp();
        }
        catch
        {
            LockCore(VaultLockReason.IntegrityFailure);
            throw;
        }
        _lastLockReason = VaultLockReason.None;
        _failedUnlocks = 0;
        _lastFailure = 0;
        MarkActivity();
    }

    private static bool IsIntegrityError(Exception ex) => ex is CryptographicException
        or InvalidDataException or IOException or UnauthorizedAccessException or System.Security.SecurityException;

    private void StartWatcher()
    {
        // Monitor the directory rather than the file handle: atomic replacement
        // changes the file object. Ignore unrelated files and temporary writes.
        var watcher = new FileSystemWatcher(_repository.VaultDirectory)
        {
            IncludeSubdirectories = false,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size |
                NotifyFilters.CreationTime | NotifyFilters.Security | NotifyFilters.Attributes
        };
        _watcher = watcher;
        watcher.Changed += OnWatchedChange;
        watcher.Created += OnWatchedChange;
        watcher.Deleted += OnWatchedChange;
        watcher.Renamed += OnWatchedChange;
        watcher.Error += OnWatcherError;
        watcher.EnableRaisingEvents = true;
    }

    private static bool IsProtectedName(string? name) =>
        string.Equals(name, VaultFileStore.FileName, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, VaultFileStore.MarkerName, StringComparison.OrdinalIgnoreCase);

    private void OnWatchedChange(object sender, FileSystemEventArgs args)
    {
        if (!IsProtectedName(args.Name) &&
            !(args is RenamedEventArgs renamed && IsProtectedName(renamed.OldName))) return;
        lock (_gate)
        {
            if (_disposed || !ReferenceEquals(sender, _watcher) || _vault is null) return;
            // All app saves and watcher checks share _gate. Own replacement
            // events see the new committed stamp, not a transient old one.
            VerifyOrLock();
        }
    }

    private void OnWatcherError(object sender, ErrorEventArgs args)
    {
        lock (_gate)
        {
            if (_disposed || !ReferenceEquals(sender, _watcher) || _vault is null) return;
            LockCore(VaultLockReason.IntegrityFailure);
        }
    }

    private void VerifyOrLock()
    {
        if (_vault is null) return;
        try { _vault.VerifyCurrentFile(); }
        catch (Exception) { LockCore(VaultLockReason.IntegrityFailure); }
        finally { _lastIntegrityCheck = _clock.GetTimestamp(); }
    }

    private UnlockedVault RequireUnlocked()
    {
        EnsureNotDisposed();
        ExpireIfIdle();
        return _vault ?? throw new InvalidOperationException("The vault is locked.");
    }

    private void RequireLocked()
    {
        EnsureNotDisposed();
        ExpireIfIdle();
        if (_vault is not null)
            throw new InvalidOperationException("The vault is already unlocked.");
    }

    private void MarkActivity()
        => _lastActivity = _clock.GetTimestamp();

    private void ExpireIfIdle()
    {
        if (_vault is not null && _clock.GetElapsedTime(_lastActivity) >= _inactivityTimeout)
            LockCore(VaultLockReason.Inactivity);
    }

    private void LockCore(VaultLockReason reason)
    {
        UnlockedVault? vault = _vault;
        _vault = null; // Never expose an unlocked session after this point.
        _lastLockReason = reason;
        FileSystemWatcher? watcher = _watcher;
        _watcher = null;
        // Never allow a cleanup exception to escape a filesystem callback.
        try { watcher?.Dispose(); }
        catch (Exception) { }
        try { vault?.Dispose(); } // Zero key and release exclusive lock.
        catch (Exception) { }
    }

    private TimeSpan RemainingUnlockDelay()
    {
        // First failed attempt has no delay, then 1, 2, 4, 8 seconds maximum.
        if (_failedUnlocks < 2)
            return TimeSpan.Zero;
        int seconds = 1 << Math.Min(_failedUnlocks - 2, 3);
        TimeSpan elapsed = _clock.GetElapsedTime(_lastFailure);
        TimeSpan remaining = TimeSpan.FromSeconds(seconds) - elapsed;
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    private void OnTimer()
    {
        try
        {
            lock (_gate)
            {
                if (!_disposed)
                {
                    ExpireIfIdle();
                    if (_vault is not null && _clock.GetElapsedTime(_lastIntegrityCheck) >= IntegrityCheckInterval)
                        VerifyOrLock();
                }
            }
        }
        catch (Exception)
        {
            // A callback exception must not terminate the application.
            // Make the session inaccessible even if disposing it fails.
            lock (_gate)
            {
                if (!_disposed && _vault is not null)
                {
                    try { LockCore(VaultLockReason.IntegrityFailure); }
                    catch (Exception) { _vault = null; }
                }
            }
        }
    }

    private void EnsureNotDisposed()
    {
        if (_disposed)
            throw new ObjectDisposedException(nameof(VaultSessionManager));
    }

    private static void ValidateTimeout(TimeSpan timeout)
    {
        if (timeout <= TimeSpan.Zero || timeout > MaximumInactivityTimeout)
            throw new ArgumentOutOfRangeException(nameof(timeout),
                "The inactivity timeout must be positive and no greater than 24 hours.");
    }
}

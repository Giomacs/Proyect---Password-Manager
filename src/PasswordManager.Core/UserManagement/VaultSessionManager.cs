using PasswordManager.Core.Auditing;
using System.Security.Cryptography;
using PasswordManager.Core.Models;
using PasswordManager.Core.Security;
using PasswordManager.Core.Storage;

namespace PasswordManager.Core.UserManagement;

/// <summary>
/// Single-profile authenticated session boundary for the WPF application.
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
    private VaultLockReason _lastLockReason = VaultLockReason.None;
    private bool _disposed;
    private bool _retryStateErrorReported;

    /// <summary>
    /// Production session. Uses the fixed per-user vault location and a
    /// background timer that checks inactivity without requiring UI activity.
    /// </summary>
    public VaultSessionManager(TimeSpan? inactivityTimeout = null)
        : this(new VaultRepository(), new StopwatchSessionClock(),
            inactivityTimeout ?? DefaultInactivityTimeout, startBackgroundTimer: true)
    { }

    public static VaultSessionManager ForProfile(string name, TimeSpan? inactivityTimeout = null)
        => new(VaultRepository.ForProfile(name), new StopwatchSessionClock(),
            inactivityTimeout ?? DefaultInactivityTimeout, startBackgroundTimer: true);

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
        _repository.Audit.Record(SecurityEvent.SessionStarted);

        if (startBackgroundTimer)
        {
            // Timers are checks, not activity. Polling never extends the session.
            // Every public credential operation also checks expiry immediately.
            _timer = new Timer(static state => ((VaultSessionManager)state!).OnTimer(),
                this, dueTime: TimeSpan.FromMilliseconds(250),
                period: TimeSpan.FromMilliseconds(250));
        }
    }

    public bool AuditHealthy => _repository.Audit.Healthy;

    public void ReportValidationFailure() => _repository.Audit.Record(SecurityEvent.ValidationFailure);
    public void ReportUnexpectedFailure() => _repository.Audit.Record(SecurityEvent.OperationFailure);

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
    /// Persisted admission delay. Argon2id remains the offline guessing control.
    /// </summary>
    public TimeSpan UnlockRetryAfter
    {
        get
        {
            lock (_gate)
            {
                EnsureNotDisposed();
                try
                {
                    TimeSpan delay = _vault is not null ? TimeSpan.Zero : _repository.UnlockRetryAfter(_clock.UtcNow);
                    _retryStateErrorReported = false;
                    return delay;
                }
                catch (Exception ex)
                {
                    // The UI polls this property every second. Record a failure once per episode.
                    if (!_retryStateErrorReported)
                        _repository.Audit.Record(SecurityErrorPolicy.Classify(ex));
                    _retryStateErrorReported = true;
                    throw;
                }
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

    public void CreateVault(ReadOnlySpan<char> masterPassword, ReadOnlySpan<char> alternativePassword)
    {
        lock (_gate)
        {
            RequireLocked();
            Activate(_repository.CreateNew(masterPassword, alternativePassword));
        }
    }

    public void ConfigureAlternative(ReadOnlySpan<char> masterPassword, ReadOnlySpan<char> alternativePassword)
    {
        lock (_gate)
        {
            RequireLocked();
            Activate(_repository.ConfigureAlternative(masterPassword, alternativePassword, _clock));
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
            UnlockedVault vault = _repository.Open(masterPassword, _clock);
            Activate(vault);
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
                _repository.Audit.Record(SecurityEvent.RecordsListed);
                return result;
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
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
                _repository.Audit.Record(SecurityEvent.SecretAccessed);
                return result;
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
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
                _repository.Audit.Record(SecurityEvent.MetadataAccessed);
                return result;
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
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
                _repository.Audit.Record(SecurityEvent.SecretAccessed);
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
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
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
                throw;
            }
            MarkActivity();
            _repository.Audit.Record(SecurityEvent.RecordCreated);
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
                { _repository.Audit.Record(SecurityEvent.AccessDenied); return false; }
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
                throw;
            }
            MarkActivity();
            _repository.Audit.Record(SecurityEvent.RecordUpdated);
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
                if (!vault.DeleteCredential(id)) { _repository.Audit.Record(SecurityEvent.AccessDenied); return false; }
            }
            catch (Exception ex)
            {
                HandleOperationFailure(ex);
                throw;
            }
            MarkActivity();
            _repository.Audit.Record(SecurityEvent.RecordDeleted);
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
            _repository.Audit.Record(SecurityEvent.SessionClosed);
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
        MarkActivity();
    }

    private void HandleOperationFailure(Exception error)
    {
        // Fail closed on integrity and unexpected failures, not ordinary bad input/unknown IDs.
        if (SecurityErrorPolicy.IsIntegrityError(error) || !SecurityErrorPolicy.IsExpected(error))
        {
            LockCore(VaultLockReason.IntegrityFailure);
            if (SecurityErrorPolicy.Classify(error) != SecurityEvent.IntegrityFailure)
                _repository.Audit.Record(SecurityErrorPolicy.Classify(error));
        }
        else _repository.Audit.Record(SecurityErrorPolicy.Classify(error));
    }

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
        string.Equals(name, VaultFileStore.MarkerName, StringComparison.OrdinalIgnoreCase) ||
        string.Equals(name, AuthenticationStateStore.FileName, StringComparison.OrdinalIgnoreCase);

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
        if (_vault is null)
        { _repository.Audit.Record(SecurityEvent.AccessDenied); throw new InvalidOperationException("The vault is locked."); }
        return _vault;
    }

    private void RequireLocked()
    {
        EnsureNotDisposed();
        ExpireIfIdle();
        if (_vault is not null)
        { _repository.Audit.Record(SecurityEvent.AccessDenied); throw new InvalidOperationException("The vault is already unlocked."); }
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
        bool cleanupFailed = false;
        try { watcher?.Dispose(); }
        catch (Exception) { cleanupFailed = true; }
        try { vault?.Dispose(); } // Zero key and release exclusive lock before auditing.
        catch (Exception) { cleanupFailed = true; }
        if (cleanupFailed) _repository.Audit.Record(SecurityEvent.CleanupFailure);
        if (vault is not null)
            _repository.Audit.Record(reason switch
            {
                VaultLockReason.Inactivity => SecurityEvent.AutoLock,
                VaultLockReason.IntegrityFailure => SecurityEvent.IntegrityFailure,
                VaultLockReason.StorageFailure => SecurityEvent.StorageFailure,
                _ => SecurityEvent.VaultLocked
            });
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

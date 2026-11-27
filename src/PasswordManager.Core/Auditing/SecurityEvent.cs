namespace PasswordManager.Core.Auditing;

// Closed vocabulary: never accept arbitrary message text, identifiers or exception data.
internal enum SecurityEvent
{
    SessionStarted, VaultCreated, AuthSuccess, AuthFailure, AuthThrottled,
    VaultLocked, AutoLock, SessionClosed, IntegrityFailure, StorageFailure,
    ValidationFailure, AccessDenied, RecordsListed, RecordCreated, RecordUpdated,
    RecordDeleted, MetadataAccessed, SecretAccessed, OperationFailure, CleanupFailure
}

public static class SecurityErrorPolicy
{
    public static bool IsExpected(Exception error) => error is
        System.Security.Cryptography.CryptographicException or InvalidDataException or IOException
        or UnauthorizedAccessException or ArgumentException or InvalidOperationException or KeyNotFoundException
        or System.Runtime.InteropServices.ExternalException or System.Security.SecurityException;

    internal static bool IsIntegrityError(Exception error) => error is
        System.Security.Cryptography.CryptographicException or InvalidDataException or IOException
        or UnauthorizedAccessException or System.Security.SecurityException;

    internal static SecurityEvent Classify(Exception error, bool authentication = false) => error switch
    {
        ArgumentException => SecurityEvent.ValidationFailure,
        InvalidDataException => SecurityEvent.IntegrityFailure,
        System.Security.Cryptography.CryptographicException => authentication ? SecurityEvent.AuthFailure : SecurityEvent.IntegrityFailure,
        UnauthorizedAccessException or System.Security.SecurityException or KeyNotFoundException or InvalidOperationException => SecurityEvent.AccessDenied,
        IOException => SecurityEvent.StorageFailure,
        _ => SecurityEvent.OperationFailure
    };
}

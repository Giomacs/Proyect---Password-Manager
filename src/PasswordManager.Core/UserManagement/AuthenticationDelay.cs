namespace PasswordManager.Core.UserManagement;

/// <summary>Bounded demonstration policy. A five-year lockout is intentionally not a production default.</summary>
internal static class AuthenticationDelay
{
    internal const int MaximumFailures = 28;
    internal const long MaximumSeconds = 157_680_000; // 5 * 365 days
    internal static TimeSpan ForFailures(int failures)
    {
        if (failures < 0) throw new ArgumentOutOfRangeException(nameof(failures));
        long seconds = failures switch
        {
            <= 2 => 0, 3 => 5, 4 => 15, 5 => 30, 6 => 60, 7 => 120,
            >= MaximumFailures => MaximumSeconds,
            _ => Math.Min(MaximumSeconds, 300L << (failures - 8))
        };
        return TimeSpan.FromSeconds(seconds);
    }
}

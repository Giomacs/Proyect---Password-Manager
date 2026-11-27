using PasswordManager.Core.Models;

namespace PasswordManager.Core.Validation;

/// <summary>Validation only. No logging, persistence, or password transformation.</summary>
public static class CredentialValidator
{
    public static ValidationResult Validate(CredentialInput? input)
        => Validate(input, (input?.Password).AsSpan());

    public static ValidationResult Validate(CredentialInput? input, ReadOnlySpan<char> password,
        bool allowEmptyPassword = false)
        => ValidateCore(input, password, allowEmptyPassword, newInput: true);

    // Existing v1 records may contain website text or Unicode formatting
    // accepted by the earlier application. Do not lock out the owner solely
    // for a newly introduced display rule. Enforce it on the next edit.
    internal static ValidationResult ValidateStored(CredentialInput? input, ReadOnlySpan<char> password)
        => ValidateCore(input, password, false, newInput: false);

    private static ValidationResult ValidateCore(CredentialInput? input, ReadOnlySpan<char> password,
        bool allowEmptyPassword, bool newInput)
    {
        var result = new ValidationResult();
        if (input is null)
        {
            result.Add("credential", "required");
            return result;
        }

        ValidateText(result, "title", input.Title, 1, ValidationLimits.TitleMaxChars, required: true, newInput: newInput);
        ValidateText(result, "username", input.Username, 0, ValidationLimits.UsernameMaxChars, newInput: newInput);
        ValidateText(result, "url", input.Url, 0, ValidationLimits.UrlMaxChars, newInput: newInput);
        ValidateText(result, "notes", input.Notes, 0, ValidationLimits.NotesMaxChars, multiline: true, newInput: newInput);
        ValidateSecret(result, "password", password, allowEmptyPassword ? 0 : 1,
            ValidationLimits.CredentialPasswordMaxChars);
        if (newInput && input.Url is { Length: > 0 } url &&
            url.Length <= ValidationLimits.UrlMaxChars && HasValidUtf16(url) && !IsSupportedWebsite(url))
            result.Add("url", "invalid_website");
        if (password.Length <= ValidationLimits.CredentialPasswordMaxChars && password.Contains('\0'))
            result.Add("password", "invalid_characters");
        return result;
    }

    public static ValidationResult ValidateMasterPassword(string? password)
        => ValidateMasterPassword(password.AsSpan());

    public static ValidationResult ValidateMasterPassword(ReadOnlySpan<char> password)
    {
        var result = new ValidationResult();
        ValidateSecret(result, "masterPassword", password,
            ValidationLimits.MasterPasswordMinChars,
            ValidationLimits.MasterPasswordMaxChars);
        return result;
    }

    // Creation is stricter than authentication of already-created v1 vaults.
    public static ValidationResult ValidateNewMasterPassword(ReadOnlySpan<char> password)
    {
        ValidationResult result = ValidateMasterPassword(password);
        if (password.Length <= ValidationLimits.MasterPasswordMaxChars)
        {
            if (password.Contains('\0')) result.Add("masterPassword", "invalid_characters");
            if (password.Length > 0 && IsAllWhitespace(password)) result.Add("masterPassword", "whitespace_only");
        }
        return result;
    }

    public static ValidationResult ValidateSearch(string? query)
    {
        var result = new ValidationResult();
        ValidateText(result, "search", query, 0, ValidationLimits.SearchMaxChars, newInput: true);
        return result;
    }

    internal static void RequireRecordId(Guid id)
    {
        if (id == Guid.Empty) throw new ArgumentException("Invalid record identifier.", nameof(id));
    }

    private static bool IsSupportedWebsite(string value)
    {
        // Store the original string unchanged. Bare hostnames with a domain,
        // IP addresses and localhost are accepted as website references.
        foreach (char ch in value)
            if (char.IsWhiteSpace(ch) || char.IsControl(ch) || ch == '\\') return false;
        bool explicitScheme = value.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
            value.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        if (!explicitScheme && (value.StartsWith('/') || value.Contains("://", StringComparison.Ordinal)))
            return false;
        string candidate = explicitScheme ? value : "https://" + value;
        ReadOnlySpan<char> authority = candidate.AsSpan(candidate.IndexOf("://", StringComparison.Ordinal) + 3);
        int end = authority.IndexOfAny('/', '?', '#');
        if (end >= 0) authority = authority[..end];
        if (authority.IsEmpty || authority.Contains('@')) return false;
        if (!Uri.TryCreate(candidate, UriKind.Absolute, out Uri? uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps) ||
            !uri.IsWellFormedOriginalString() || uri.UserInfo.Length != 0 || uri.Host.Length == 0)
            return false;
        return uri.HostNameType is UriHostNameType.IPv4 or UriHostNameType.IPv6 ||
            (uri.HostNameType == UriHostNameType.Dns &&
             (explicitScheme || uri.Host.Contains('.') || uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase)));
    }

    private static void ValidateText(
        ValidationResult result, string field, string? text,
        int minLength, int maxLength, bool required = false, bool multiline = false, bool newInput = false)
    {
        // An omitted optional field is treated as an empty field later on.
        if (text is null)
        {
            if (required) result.Add(field, "required");
            return;
        }
        if (text.Length > maxLength)
        {
            result.Add(field, "too_long");
            return;
        }
        if (text.Length < minLength || (required && string.IsNullOrWhiteSpace(text)))
            result.Add(field, "required");
        if (!HasValidUtf16(text) || HasForbiddenControls(text, multiline, newInput))
            result.Add(field, "invalid_characters");
    }

    private static void ValidateSecret(ValidationResult result, string field,
        ReadOnlySpan<char> value, int minLength, int maxLength)
    {
        if (value.Length < minLength) result.Add(field, "too_short");
        if (value.Length > maxLength) { result.Add(field, "too_long"); return; }
        if (!HasValidUtf16(value)) result.Add(field, "invalid_characters");
        // Never trim, case-fold or normalize a secret.
    }

    private static bool HasForbiddenControls(string value, bool multiline, bool newInput)
    {
        foreach (char ch in value)
        {
            // Reject direction overrides and invisible formatting commonly
            // used to disguise displayed text; preserve ordinary Unicode.
            if (newInput && (ch is '\u061c' or '\u200e' or '\u200f' or '\u200b' or '\u2060' or '\ufeff' ||
                ch is >= '\u202a' and <= '\u202e' || ch is >= '\u2066' and <= '\u2069' ||
                (!multiline && ch is ('\u2028' or '\u2029')))) return true;
            if (!char.IsControl(ch)) continue;
            if (multiline && (ch is '\r' or '\n' or '\t')) continue;
            return true;
        }
        return false;
    }

    private static bool IsAllWhitespace(ReadOnlySpan<char> value)
    {
        foreach (char ch in value) if (!char.IsWhiteSpace(ch)) return false;
        return true;
    }

    private static bool HasValidUtf16(ReadOnlySpan<char> value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char ch = value[i];
            if (char.IsHighSurrogate(ch))
            {
                if (i + 1 >= value.Length || !char.IsLowSurrogate(value[i + 1]))
                    return false;
                i++; // The low surrogate belongs to this pair.
            }
            else if (char.IsLowSurrogate(ch))
            {
                return false;
            }
        }
        return true;
    }
}

namespace Ivory.Domain;

public interface IAuthorizationCodeStore
{
    Task<AuthorizationCode?> Get(string code);
    Task Update(AuthorizationCode consumed);
}

public record AuthorizationCode(string Code, DateTime CreatedAt, bool Consumed, string ClientId, string? RedirectUri, string? VerifierCode);

internal class AuthorizationCodeManager(IAuthorizationCodeStore authCodeStore, TimeProvider timeProvider)
{
    private static int DefaultTimeToLiveInMinutes => 10;

    internal async Task<AuthorizationCodeChallengeResult> ChallengeCode(AuthorizationCodeGrantRequest grantRequest)
    {
        var code = await authCodeStore.Get(grantRequest.Code);

        if (code == null)
            return Error("invalid_grant", "Authorization code is invalid or was never issued.");

        if (code.Consumed)
            return Error("invalid_grant", "The authorization code has expired or has already been used.");

        var consumed = code with { Consumed = true };
        await  authCodeStore.Update(consumed);

        if (IsExpired(code, timeProvider))
            return Error("invalid_grant", "The authorization code has expired or has already been used.");

        if (grantRequest.ClientId != code.ClientId)
            return Error("invalid_client", "Client authentication failed due to unknown client or invalid credentials.");

        if (!string.IsNullOrWhiteSpace(code.RedirectUri) && grantRequest.RedirectUri != code.RedirectUri)
            return Error("invalid_grant", "Mismatched redirect URI.");

        return new AuthorizationCodeChallengeResult.Success(code);
    }

    private static bool IsExpired(AuthorizationCode code, TimeProvider timeProvider)
    {
        return timeProvider.GetUtcNow() > code.CreatedAt.AddMinutes(DefaultTimeToLiveInMinutes);
    }

    private static AuthorizationCodeChallengeResult.Failure Error(string code, string description) => new(code, description);
}

public abstract record AuthorizationCodeChallengeResult
{
    public record Success(AuthorizationCode Code) : AuthorizationCodeChallengeResult;

    public record Failure(string Code, string Description) : AuthorizationCodeChallengeResult;
}
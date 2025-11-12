using System;

namespace Ivory.Domain;

public class TokenAuthority(IAuthorizationCodeStore authCodeStore, Func<DateTime> timeProvider)
{
    private static int DefaultTimeToLiveInMinutes => 10;


    public async Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(
       AuthorizationCodeGrantRequest grantRequest)
    {
        var code = authCodeStore.Get(grantRequest.Code);

        if (code == null)
            return Error("invalid_grant", "Authorization code is invalid or was never issued.");

        if (IsExpired(code, timeProvider) || code.Consumed)
            return Error("invalid_grant", "The authorization code has expired or has already been used.");

        if (grantRequest.ClientId != code.ClientId)
            return Error("invalid_client", "Client authentication failed due to unknown client or invalid credentials.");

        if (!string.IsNullOrWhiteSpace(code.RedirectUri) && grantRequest.RedirectUri != code.RedirectUri)
            return Error("invalid_grant", "Mismatched redirect URI.");

        return new AuthorizationCodeGrantResult.TokenGrant();
    }

    public static Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(
        AuthorizationCodeGrantRequest grant,
        IAuthorizationCodeStore store,
        Func<DateTime> timeProvider) => new TokenAuthority(store, timeProvider).GrantAuthorizationCodeToken(grant);

    private static AuthorizationCodeGrantResult.GrantError Error(string code, string description) => new(code, description);

    private static bool IsExpired(AuthorizationCode code, Func<DateTime> timeProvider)
    {
        return timeProvider() > code.CreatedAt.AddMinutes(DefaultTimeToLiveInMinutes);
    }
}

public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}


public interface IAuthorizationCodeStore
{
    AuthorizationCode? Get(string code);
}

public record AuthorizationCode(string Code, DateTime CreatedAt, bool Consumed, string ClientId, string? RedirectUri);
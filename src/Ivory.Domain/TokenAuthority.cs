using System;

namespace Ivory.Domain;

public class TokenAuthority(IAuthorizationCodeStore authCodeStore, IClientStore clientStore, TimeProvider timeProvider)
{
    private static int DefaultTimeToLiveInMinutes => 10;
    private readonly ClientManager _clientManager = new(clientStore);

    public async Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(
       AuthorizationCodeGrantRequest grantRequest)
    {
        if (grantRequest.GrantType != "authorization_code")
            throw new InvalidOperationException("Method must be invoked on grant with grant type 'authorization_code'.");

        var code = authCodeStore.Get(grantRequest.Code);
        if (code == null)
            return Error("invalid_grant", "Authorization code is invalid or was never issued.");

        var codeError = ChallengeCode(grantRequest, code);
        if (codeError != null) return codeError;

        var clientError = _clientManager.ChallengeClient(grantRequest, code);
        if (clientError != null) return clientError;

        return new AuthorizationCodeGrantResult.TokenGrant();
    }

    private AuthorizationCodeGrantResult.GrantError? ChallengeCode(AuthorizationCodeGrantRequest grantRequest, AuthorizationCode code)
    {
        if (IsExpired(code, timeProvider) || code.Consumed)
            return Error("invalid_grant", "The authorization code has expired or has already been used.");

        if (grantRequest.ClientId != code.ClientId)
            return Error("invalid_client", "Client authentication failed due to unknown client or invalid credentials.");

        if (!string.IsNullOrWhiteSpace(code.RedirectUri) && grantRequest.RedirectUri != code.RedirectUri)
            return Error("invalid_grant", "Mismatched redirect URI.");

        return null;
    }

    private static AuthorizationCodeGrantResult.GrantError Error(string code, string description) => new(code, description);

    private static bool IsExpired(AuthorizationCode code, TimeProvider timeProvider)
    {
        return timeProvider.GetUtcNow() > code.CreatedAt.AddMinutes(DefaultTimeToLiveInMinutes);
    }
}


public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode, string? ClientSecret);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}


public interface IAuthorizationCodeStore
{
    AuthorizationCode? Get(string code);
}

public record AuthorizationCode(string Code, DateTime CreatedAt, bool Consumed, string ClientId, string? RedirectUri, string? VerifierCode);

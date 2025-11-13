using System;

namespace Ivory.Domain;

public class TokenAuthority(IAuthorizationCodeStore authCodeStore, IClientStore clientStore, TimeProvider timeProvider)
{
    private readonly AuthorizationCodeManager _authorizationCodeManager = new(authCodeStore, timeProvider);
    private readonly ClientManager _clientManager = new(clientStore);

    public async Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(
       AuthorizationCodeGrantRequest grantRequest)
    {
        if (grantRequest.GrantType != "authorization_code")
            throw new InvalidOperationException("Method must be invoked on grant with grant type 'authorization_code'.");

        var codeError = _authorizationCodeManager.ChallengeCode(grantRequest, out var code);
        if (codeError != null) return codeError;

        var clientError = _clientManager.ChallengeClient(grantRequest, code!);
        if (clientError != null) return clientError;

        return new AuthorizationCodeGrantResult.TokenGrant();
    }
}


public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode, string? ClientSecret);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}

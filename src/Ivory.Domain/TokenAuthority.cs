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

        var codeResult = _authorizationCodeManager.ChallengeCode(grantRequest);
        if (codeResult is AuthorizationCodeChallengeResult.Failure codeFailure)
            return Error(codeFailure.Code, codeFailure.Description);

        var code = ((AuthorizationCodeChallengeResult.Success)codeResult).Code;

        var clientResult = _clientManager.ChallengeClient(grantRequest, code);
        if (clientResult is ClientChallengeResult.Failure clientFailure)
            return Error(clientFailure.Code, clientFailure.Description);

        return new AuthorizationCodeGrantResult.TokenGrant();
    }

    private static AuthorizationCodeGrantResult.GrantError Error(string code, string description) => new(code, description);

}


public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode, string? ClientSecret);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}

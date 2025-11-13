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

        return await _authorizationCodeManager.ChallengeCode(grantRequest) switch
        {
            AuthorizationCodeChallengeResult.Failure codeFailure => Error(codeFailure.Code, codeFailure.Description),
            AuthorizationCodeChallengeResult.Success codeSuccess =>
               await _clientManager.ChallengeClient(grantRequest, codeSuccess.Code) switch
               {
                   ClientChallengeResult.Failure clientFailure => Error(clientFailure.Code, clientFailure.Description),
                   ClientChallengeResult.Success => new AuthorizationCodeGrantResult.TokenGrant(),
                   _ => throw new InvalidOperationException($"Unexpected type for [{typeof(ClientChallengeResult).FullName}]")
               },
            _ => throw new InvalidOperationException($"Unexpected type for [{typeof(AuthorizationCodeChallengeResult).FullName}]")
        };
    }

    private static AuthorizationCodeGrantResult.GrantError Error(string code, string description) => new(code, description);
}

public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode, string? ClientSecret);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}

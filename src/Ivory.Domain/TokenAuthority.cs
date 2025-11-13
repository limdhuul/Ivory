using System;

namespace Ivory.Domain;

public class TokenAuthority(IAuthorizationCodeStore authCodeStore, IClientStore clientStore, TimeProvider timeProvider)
{
    private static int DefaultTimeToLiveInMinutes => 10;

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

        var clientError = ChallengeClient(grantRequest, code);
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

    private AuthorizationCodeGrantResult.GrantError? ChallengeClient(AuthorizationCodeGrantRequest grantRequest, AuthorizationCode code)
    {
        var client = clientStore.Get(grantRequest.ClientId);

        if (client == null)
            return Error("invalid_client", "Client authentication failed or client not found.");

        if (client.IsConfidential)
        {
            if (grantRequest.ClientSecret != client.Secret)
                return Error("invalid_client", "Client authentication failed: invalid client credentials.");

            if (code.VerifierCode != null && grantRequest.VerifierCode != code.VerifierCode)
                return Error("invalid_grant", "PKCE verification failed: code_verifier does not match code_challenge.");
        }
        else
        {
            if (grantRequest.ClientSecret != null)
                return Error("unauthorized_client", "Public clients must not use client_secret for authentication.");

            if (string.IsNullOrWhiteSpace(grantRequest.VerifierCode))
                return Error("invalid_request", "Missing code_verifier parameter.");

            if (string.IsNullOrWhiteSpace(code.VerifierCode))
                throw new InvalidOperationException("Authorization code on public client is missing a required code verifier. This indicates a system integrity violation.");

            if (grantRequest.VerifierCode != code.VerifierCode)
                return Error("invalid_grant", "PKCE verification failed: code_verifier does not match code_challenge.");
        }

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


public interface IClientStore
{
    Client? Get(string id);
}

public record Client(string Id, bool IsConfidential, string? Secret);
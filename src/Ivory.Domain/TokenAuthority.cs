namespace Ivory.Domain;

public class TokenAuthority
{
    public static async Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(AuthorizationCodeGrantRequest grant, IAuthorizationCodeStore store)
    {
        var code = store.Get(grant.Code);

        if (code == null)
            return new AuthorizationCodeGrantResult.GrantError("invalid_grant", "Authorization code is invalid or was never issued.");

        return new AuthorizationCodeGrantResult.GrantError("invalid_grant", "The authorization code has expired or has already been used.");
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

public record AuthorizationCode(string Code);
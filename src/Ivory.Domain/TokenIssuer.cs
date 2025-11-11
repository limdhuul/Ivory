namespace Ivory.Domain;

public class TokenIssuer
{
    public static async Task<AuthorizationCodeGrantResult> GrantAuthorizationCodeToken(AuthorizationCodeGrantRequest grant)
    {
        return new AuthorizationCodeGrantResult.GrantError("invalid_grant", "Authorization code is invalid or was never issued.");
    }
}

public record AuthorizationCodeGrantRequest(string GrantType, string Code, string? RedirectUri, string ClientId, string? VerifierCode);

public abstract record AuthorizationCodeGrantResult
{
    public record TokenGrant() : AuthorizationCodeGrantResult;

    public record GrantError(string Code, string Description) : AuthorizationCodeGrantResult;
}

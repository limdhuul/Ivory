namespace Ivory.Domain;

public interface IClientStore
{
    Task<Client?> Get(string id);
}

public record Client(string Id, bool IsConfidential, string? Secret);

internal class ClientManager(IClientStore clientStore)
{
    internal async Task<ClientChallengeResult> ChallengeClient(AuthorizationCodeGrantRequest grantRequest, AuthorizationCode code)
    {
        var client = await clientStore.Get(grantRequest.ClientId);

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

        return new ClientChallengeResult.Success();
    }

    private static ClientChallengeResult.Failure Error(string code, string description) => new(code, description);
}

public abstract record ClientChallengeResult
{
    public record Success() : ClientChallengeResult;

    public record Failure(string Code, string Description) : ClientChallengeResult;
}
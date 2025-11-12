using Ivory.Domain;

namespace Test.Ivory.Domain;

public class AuthorizationCodeFlow
{
    public class Fails
    {
        /*
        | **Valid authorization code** | The `code` must be issued by a prior successful authorization request. |
        | **Unexpired code** | The authorization code must not be expired or already used. |
        | **Matching `client_id`** | The `client_id` in the token request must match the one used during authorization. |
        | **Matching `redirect_uri`** | If `redirect_uri` was included in the authorization request, it must be included and match exactly in the token request. |
        | **Valid client authentication** | Confidential clients must authenticate using `client_secret`, while public clients must use PKCE (`code_verifier`). |
        | **Matching `code_verifier`** | If PKCE was used, the `code_verifier` must match the `code_challenge` from the authorization request. |
        | **Correct grant type** | The `grant_type` must be `authorization_code`. |
        | **Authorization code not reused** | The code must be used only once. Replay attempts must be rejected. |
       */

        [Test]
        internal async Task WhenCodeDoesNotMatchASuccessfulAuthorizationRequest()
        {
            AuthorizationCodeGrantRequest grant = new("authorization_code", "123", null, "456", null);
            var codeStore = new InMemoryAuthorizationCodeStore([]);

            var result = await TokenAuthority.GrantAuthorizationCodeToken(grant, codeStore);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            using var _ = Assert.Multiple();
            Assert.NotNull(error);
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("Authorization code is invalid or was never issued.");
        }

        [Test]
        internal async Task WhenMatchingAuthorizationCodeHasExpired()
        {
            AuthorizationCodeGrantRequest grant = new("authorization_code", "123", null, "456", null);
            var codeStore = new InMemoryAuthorizationCodeStore([new AuthorizationCode("123")]);

            var result = await TokenAuthority.GrantAuthorizationCodeToken(grant, codeStore);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
        }
    }
}

internal class InMemoryAuthorizationCodeStore(IEnumerable<AuthorizationCode> source) : IAuthorizationCodeStore
{
    private readonly List<AuthorizationCode> _items = source.ToList();

    public AuthorizationCode? Get(string code) => _items.FirstOrDefault(item => item.Code == code);
}
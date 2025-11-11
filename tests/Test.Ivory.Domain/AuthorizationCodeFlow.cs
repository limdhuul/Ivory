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
            // Given
            AuthorizationCodeGrantRequest grant = new("authorization_code", "123", null, "456", null);

            // When called
            var result = await TokenIssuer.GrantAuthorizationCodeToken(grant);

            // Then fails
            var error = result as AuthorizationCodeGrantResult.GrantError;
            using var _ = Assert.Multiple();
            Assert.NotNull(error);
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("Authorization code is invalid or was never issued.");
        }
        }
    }
}

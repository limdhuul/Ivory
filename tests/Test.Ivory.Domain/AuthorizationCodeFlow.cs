using Ivory.Domain;

namespace Test.Ivory.Domain;

public static class AuthorizationCodeFlow
{
    public class Should
    {
        //| Field             | Description                                                                 |
        //|------------------|-----------------------------------------------------------------------------|
        //| `access_token`    | The OAuth 2.0 access token                                                  |
        //| `token_type`      | Usually `Bearer`                                                            |
        //| `expires_in`      | Lifetime of the access token in seconds                                    |
        //| `refresh_token`   | Optional; used to obtain new access tokens                                 |
        //| `id_token`        | The OpenID Connect ID token(JWT) containing user identity claims          |
        //| `scope`           | Optional; scopes granted by the authorization server                       |

        [Test]
        internal async Task ReturnATokenGrant()
        {
            Given(out var tokenAuth, out var grantRequest);

            var result = await tokenAuth.GrantAuthorizationCodeToken(grantRequest);

            var tokenGrant = result as AuthorizationCodeGrantResult.TokenGrant;
            Assert.NotNull(tokenGrant);
        }
    }

    public class Fails
    {
        //| Condition | Description |
        //|----------|-------------|
        //| **Valid authorization code** | The `code` must be issued by a prior successful authorization request. |
        //| **Unexpired code** | The authorization code must not be expired or already used. |
        //| **Matching `client_id`** | The `client_id` in the token request must match the one used during authorization. |
        //| **Matching `redirect_uri`** | If `redirect_uri` was included in the authorization request, it must be included and match exactly in the token request. |
        //| **Valid client authentication** | Confidential clients must authenticate using `client_secret`, while public clients must use PKCE(`code_verifier`). |
        //| **Matching `code_verifier`** | If PKCE was used, the `code_verifier` must match the `code_challenge` from the authorization request. |
        //| **Correct grant type** | The `grant_type` must be `authorization_code`. |
        //| **Authorization code not reused** | The code must be used only once.Replay attempts must be rejected. |

        [Test]
        internal async Task WhenCodeDoesNotMatchASuccessfulAuthorizationRequest()
        {
            Given(out var tokenAuth, out var validRequest);
            var grant = validRequest with { Code = "789" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(grant);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("Authorization code is invalid or was never issued.");
        }

        [Test]
        internal async Task WhenMatchingAuthorizationCodeHasExpired()
        {
            Given(out var authCodeStore, out var grantRequest, out DateTime validCheckedOn);
            var checkedOn = validCheckedOn.AddMinutes(10);

            var result = await TokenAuthority.GrantAuthorizationCodeToken(grantRequest, authCodeStore, () => checkedOn);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
        }

        [Test]
        internal async Task WhenMatchingAuthorizationCodeHasAlreadyBeenUsed()
        {
            AuthorizationCodeGrantRequest grant = new("authorization_code", "123", null, "456", null);
            var createdAt = DefaultTimestamp;
            var codeStore = new InMemoryAuthorizationCodeStore([new AuthorizationCode("123", createdAt, true, "456", null)]);
            var checkedOn = createdAt.AddMinutes(2);

            var result = await TokenAuthority.GrantAuthorizationCodeToken(grant, codeStore, () => checkedOn);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
        }

        [Test]
        internal async Task WhenClientIdInRequestDoesNotMatchClientIdInAuthorization()
        {
            Given(out var tokenAuth, out var validRequest);
            var grant = validRequest with { ClientId = "789" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(grant);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_client");
            await Assert.That(error.Description).IsEqualTo("Client authentication failed due to unknown client or invalid credentials.");
        }

        [Test]
        internal async Task WhenRedirectUriInRequestDoesNotMatchRedirectUriInAuthorization()
        {
            string?[] uriCollection = [null, "", "  ", "domain.tld", "domain.tld/", "domain.tld/page", "domain.tld/home"];
            Given(out var tokenAuth, out var validRequest);

            using var _ = Assert.Multiple();
            foreach (var uri in uriCollection)
            {
                AuthorizationCodeGrantRequest grant = validRequest with { RedirectUri = uri };

                var result = await tokenAuth.GrantAuthorizationCodeToken(grant);

                var error = result as AuthorizationCodeGrantResult.GrantError;
                Assert.NotNull(error);
                await Assert.That(error.Code).IsEqualTo("invalid_grant");
                await Assert.That(error.Description).IsEqualTo("Mismatched redirect URI.");
            }
        }
    }

    private readonly static DateTime DefaultTimestamp = new(2025, 12, 13, 14, 15, 16, 178);

    private static void Given(out InMemoryAuthorizationCodeStore authCodeStore, out AuthorizationCodeGrantRequest validRequest, out DateTime validCheckedOn)
    {
        authCodeStore = new InMemoryAuthorizationCodeStore([new AuthorizationCode("123", DefaultTimestamp, false, "456", "domain.tld/Home")]);
        validRequest = new("authorization_code", "123", "domain.tld/Home", "456", null);
        validCheckedOn = DefaultTimestamp.AddMinutes(2);
    }

    private static void Given(out TokenAuthority tokenAuthority, out AuthorizationCodeGrantRequest validRequest)
    {
        var authCodeStore = new InMemoryAuthorizationCodeStore([new AuthorizationCode("123", DefaultTimestamp, false, "456", "domain.tld/Home")]);
        tokenAuthority = new TokenAuthority(authCodeStore, () => DefaultTimestamp.AddMinutes(2));
        validRequest = new("authorization_code", "123", "domain.tld/Home", "456", null);
}
}

internal class InMemoryAuthorizationCodeStore(IEnumerable<AuthorizationCode> source) : IAuthorizationCodeStore
{
    private readonly List<AuthorizationCode> _items = [.. source];

    public AuthorizationCode? Get(string code) => _items.FirstOrDefault(item => item.Code == code);
}
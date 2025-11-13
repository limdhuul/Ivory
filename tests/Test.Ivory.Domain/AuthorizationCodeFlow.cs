using Ivory.Domain;

namespace Test.Ivory.Domain;

public static class AuthorizationCodeFlow
{
    public class Throws
    {
        [Test]
        internal async Task WhenTokenAuthorityIsInvokedWithInvalidGrantType()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var grantRequest = context.PublicClientGrantRequest;
            var request = grantRequest with { GrantType = "not_authorization_code" };

            var exception = await Assert.That(async () => await tokenAuth.GrantAuthorizationCodeToken(request)).Throws<InvalidOperationException>();
            Assert.NotNull(exception);
            await Assert.That(exception.Message).IsEqualTo("Method must be invoked on grant with grant type 'authorization_code'.");
        }

        [Test]
        internal async Task WhenAuthorizationCodeForPublicClientIsMissingVerifierCode()
        {
            string?[] verifiers = [null, "", "  ", "\t", "\r\n"];

            var builder = TestContext.CreateBuilder(TestContext.DefaultAdvance);
            var validRequest = builder.Build().PublicClientGrantRequest;

            using var _ = Assert.Multiple();
            foreach (var verifier in verifiers)
            {
                var context = builder
                    .WithdPublicClientAuthorizationCode(current => current with { VerifierCode = verifier })
                    .Build();
                var tokenAuth = context.TokenAuthority;

                var exception = await Assert.That(async () => await tokenAuth.GrantAuthorizationCodeToken(validRequest)).Throws<InvalidOperationException>();
                Assert.NotNull(exception);
                await Assert
                    .That(exception.Message)
                    .IsEqualTo("Authorization code on public client is missing a required code verifier. This indicates a system integrity violation.");
            }
        }
    }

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
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var grantRequest = context.PublicClientGrantRequest;

            var result = await tokenAuth.GrantAuthorizationCodeToken(grantRequest);

            var tokenGrant = result as AuthorizationCodeGrantResult.TokenGrant;
            Assert.NotNull(tokenGrant);
        }

        [Test]
        internal async Task ConsumeAnAuthorizationCodeOnChallenge()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var grantRequest = context.PublicClientGrantRequest;

            var successResult = await tokenAuth.GrantAuthorizationCodeToken(grantRequest);
            var failedResult = await tokenAuth.GrantAuthorizationCodeToken(grantRequest);

            var tokenGrant = successResult as AuthorizationCodeGrantResult.TokenGrant;
            var error = failedResult as AuthorizationCodeGrantResult.GrantError;
            using var _ = Assert.Multiple();
            Assert.NotNull(tokenGrant); // If it didn't succeed first, there is a problem
            Assert.NotNull(error);
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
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
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;
            var request = validRequest with { Code = "unknown-auth-code" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("Authorization code is invalid or was never issued.");
        }

        [Test]
        internal async Task WhenMatchingAuthorizationCodeHasExpired()
        {
            var context = TestContext
                .CreateBuilder(TimeSpan.FromMinutes(0))
                .Build();
            context.AdvanceTime(TimeSpan.FromMinutes(12));
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;

            var result = await tokenAuth.GrantAuthorizationCodeToken(validRequest);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
        }

        [Test]
        internal async Task WhenMatchingAuthorizationCodeHasAlreadyBeenUsed()
        {
            var context = TestContext
                .CreateBuilder(TestContext.DefaultAdvance)
                .WithConsumedPublicClientCode()
                .Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;

            var result = await tokenAuth.GrantAuthorizationCodeToken(validRequest);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("The authorization code has expired or has already been used.");
        }

        [Test]
        internal async Task WhenClientIdInRequestDoesNotMatchClientIdInAuthorization()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;
            var request = validRequest with { ClientId = "invalid-pub-id" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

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


            using var _ = Assert.Multiple();
            foreach (var uri in uriCollection)
            {
                var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
                var tokenAuth = context.TokenAuthority;
                var validRequest = context.PublicClientGrantRequest;

                AuthorizationCodeGrantRequest request = validRequest with { RedirectUri = uri };

                var result = await tokenAuth.GrantAuthorizationCodeToken(request);

                var error = result as AuthorizationCodeGrantResult.GrantError;
                Assert.NotNull(error);
                await Assert.That(error.Code).IsEqualTo("invalid_grant");
                await Assert.That(error.Description).IsEqualTo("Mismatched redirect URI.");
            }
        }

        [Test]
        internal async Task WhenClientIsNotFound()
        {
            var context = TestContext
                .CreateBuilder(TestContext.DefaultAdvance)
                .WithClientList([])
                .Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;

            var result = await tokenAuth.GrantAuthorizationCodeToken(validRequest); // Valid request but missing client

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_client");
            await Assert.That(error.Description).IsEqualTo("Client authentication failed or client not found.");
        }

        [Test]
        internal async Task WhenPublicClientGrantRequestIsMissingVerifier()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;
            var request = validRequest with { VerifierCode = null };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_request");
            await Assert.That(error.Description).IsEqualTo("Missing code_verifier parameter.");
        }

        [Test]
        internal async Task WhenPublicClientGrantRequestContainsAClientSecret()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;
            var request = validRequest with { ClientSecret = "this-should-be-null" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("unauthorized_client");
            await Assert.That(error.Description).IsEqualTo("Public clients must not use client_secret for authentication.");
        }

        [Test]
        internal async Task WhenPublicClientGrantRequestVerifierDoesNotMatchAuthorizationCodeVerifier()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            var tokenAuth = context.TokenAuthority;
            var validRequest = context.PublicClientGrantRequest;
            var request = validRequest with { VerifierCode = "invalid-pub-code" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("PKCE verification failed: code_verifier does not match code_challenge.");
        }

        [Test]
        internal async Task WhenConfidentialClientGrantRequestDoesNotMatchClientSecret()
        {

            string?[] secrets = [null, "", " ", "invalid-secret"];

            using var _ = Assert.Multiple();
            foreach (var secret in secrets)
            {
                var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
                var tokenAuth = context.TokenAuthority;
                var validRequest = context.ConfidentialClientGrantRequest;

                var request = validRequest with { ClientSecret = secret };

                var result = await tokenAuth.GrantAuthorizationCodeToken(request);

                var error = result as AuthorizationCodeGrantResult.GrantError;
                Assert.NotNull(error);
                await Assert.That(error.Code).IsEqualTo("invalid_client");
                await Assert.That(error.Description).IsEqualTo("Client authentication failed: invalid client credentials.");
            }
        }

        [Test]
        internal async Task WhenConfidentialClientGrantRequestVerifierDoesNotMatchAuthorizationCodeVerifier()
        {
            var context = TestContext.CreateBuilder(TestContext.DefaultAdvance).Build();
            TokenAuthority tokenAuth = context.TokenAuthority;
            AuthorizationCodeGrantRequest validRequest = context.ConfidentialClientGrantRequest;
            var request = validRequest with { VerifierCode = "invalid-verif" };

            var result = await tokenAuth.GrantAuthorizationCodeToken(request);

            var error = result as AuthorizationCodeGrantResult.GrantError;
            Assert.NotNull(error);
            using var _ = Assert.Multiple();
            await Assert.That(error.Code).IsEqualTo("invalid_grant");
            await Assert.That(error.Description).IsEqualTo("PKCE verification failed: code_verifier does not match code_challenge.");
        }
    }
}

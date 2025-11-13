using Ivory.Domain;
using Microsoft.Extensions.Time.Testing;

namespace Test.Ivory.Domain;

internal class TestContext
{
    public readonly static DateTime DefaultTimestamp = new(2025, 12, 13, 14, 15, 16, 178);

    private TestContext(
        TokenAuthority tokenAuthority,
        AuthorizationCodeGrantRequest confidentialClientGrantRequest,
        AuthorizationCodeGrantRequest publicClientGrantRequest) =>
        (TokenAuthority, ConfidentialClientGrantRequest, PublicClientGrantRequest) = (tokenAuthority, confidentialClientGrantRequest, publicClientGrantRequest);

    public TokenAuthority TokenAuthority { get; }
    public AuthorizationCodeGrantRequest ConfidentialClientGrantRequest { get; }
    public AuthorizationCodeGrantRequest PublicClientGrantRequest { get; }

    internal static Builder CreateBuilder() => new();

    internal class Builder
    {
        private Client[]? _clients;
        private Client _publicClient;
        private AuthorizationCode _publicClientAuthCode;
        private Func<DateTime>? _timeProvider;

        internal Builder()
        {
            _publicClient = new Client("pub-client-id", false, null);
            var pubRedirectUri = "public.domain.tld/Home";
            _publicClientAuthCode = new AuthorizationCode("pub-code-id", DefaultTimestamp, false, _publicClient.Id, pubRedirectUri, "pub-code-verif");
        }

        public TestContext Build()
        {
            var confidentialClient = new Client("conf-client-id", true, "conf-client-secret");
            var confRedirectUri = "confidential.domain.tld/Home";
            var confidentialClientAuthCode = new AuthorizationCode("conf-code-id", DefaultTimestamp, false, confidentialClient.Id, confRedirectUri, "conf-code-verif");

            var authCodeStore = new InMemoryAuthorizationCodeStore([confidentialClientAuthCode, _publicClientAuthCode]);
            var clientStore = new InMemoryClientStore(_clients ?? [confidentialClient, _publicClient]);

            var timeProvider = new FakeTimeProvider(_timeProvider?.Invoke() ?? DefaultTimestamp.AddMinutes(2));

            TestContext context = new(
                new(authCodeStore, clientStore, timeProvider),
                new("authorization_code",
                    confidentialClientAuthCode.Code,
                    confidentialClientAuthCode.RedirectUri,
                    confidentialClientAuthCode.ClientId,
                    confidentialClientAuthCode.VerifierCode,
                    confidentialClient.Secret),
                new("authorization_code",
                    _publicClientAuthCode.Code,
                    _publicClientAuthCode.RedirectUri,
                    _publicClientAuthCode.ClientId,
                    _publicClientAuthCode.VerifierCode,
                    null)
             );

            return context;
        }

        internal Builder WithClientList(IEnumerable<Client> source)
        {
            _clients = source.ToArray();
            return this;
        }

        internal Builder WithdPublicClientAuthorizationCode(Func<AuthorizationCode, AuthorizationCode> update)
        {
            _publicClientAuthCode = update(_publicClientAuthCode);
            return this;
        }

        internal Builder WithConsumedPublicClientCode()
        {
            _publicClientAuthCode = _publicClientAuthCode with { Consumed = true };
            return this;
        }

        internal Builder WithTimeProvider(Func<DateTime> timeProvider)
        {
            _timeProvider = timeProvider;
            return this;
        }
    }
}

internal class InMemoryAuthorizationCodeStore(IEnumerable<AuthorizationCode> source) : IAuthorizationCodeStore
{
    private readonly List<AuthorizationCode> _items = [.. source];

    public AuthorizationCode? Get(string code) => _items.FirstOrDefault(item => item.Code == code);
}

internal class InMemoryClientStore(IEnumerable<Client> source) : IClientStore
{
    private readonly List<Client> _items = [.. source];

    public Client? Get(string id) => _items.FirstOrDefault(item => item.Id == id);
}

using Ivory.Domain;
using Microsoft.Extensions.Time.Testing;

namespace Test.Ivory.Domain;

internal class TestContext
{
    public readonly static DateTime DefaultEpoch = new(2025, 12, 13, 14, 15, 16, 178);
    public readonly static TimeSpan DefaultAdvance = TimeSpan.FromMinutes(2);

    private FakeTimeProvider _fakeTime;
    private TestContext(
        TokenAuthority tokenAuthority,
        AuthorizationCodeGrantRequest confidentialClientGrantRequest,
        AuthorizationCodeGrantRequest publicClientGrantRequest,
        FakeTimeProvider fakeTime)
    {
        TokenAuthority = tokenAuthority;
        ConfidentialClientGrantRequest = confidentialClientGrantRequest;
        PublicClientGrantRequest = publicClientGrantRequest;
        _fakeTime = fakeTime;
    }

    public TokenAuthority TokenAuthority { get; }
    public AuthorizationCodeGrantRequest ConfidentialClientGrantRequest { get; }
    public AuthorizationCodeGrantRequest PublicClientGrantRequest { get; }

    public void AdvanceTime(TimeSpan time) => _fakeTime.Advance(time);

    internal static Builder CreateBuilder() => new();

    internal class Builder
    {
        private Client[]? _clients;
        private Client _publicClient;
        private AuthorizationCode _publicClientAuthCode;
        private TimeSpan? _advanceTime;

        internal Builder()
        {
            _publicClient = new Client("pub-client-id", false, null);
            var pubRedirectUri = "public.domain.tld/Home";
            _publicClientAuthCode = new AuthorizationCode("pub-code-id", DefaultEpoch, false, _publicClient.Id, pubRedirectUri, "pub-code-verif");
        }

        public TestContext Build()
        {
            var confidentialClient = new Client("conf-client-id", true, "conf-client-secret");
            var confRedirectUri = "confidential.domain.tld/Home";
            var confidentialClientAuthCode = new AuthorizationCode("conf-code-id", DefaultEpoch, false, confidentialClient.Id, confRedirectUri, "conf-code-verif");

            var authCodeStore = new InMemoryAuthorizationCodeStore([confidentialClientAuthCode, _publicClientAuthCode]);
            var clientStore = new InMemoryClientStore(_clients ?? [confidentialClient, _publicClient]);

            var timeProvider = new FakeTimeProvider(DefaultEpoch);
            timeProvider.Advance(_advanceTime ?? throw new InvalidOperationException("Missing test context time advancement"));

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
                    null),
                timeProvider
             );

            return context;
        }

        internal Builder WithClientList(IEnumerable<Client> source)
        {
            _clients = [.. source];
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

        internal Builder WithDefaultTimeAdvancement() => WithTimeAdvancement(DefaultAdvance);

        internal Builder WithTimeAdvancement(TimeSpan advanceTime)
        {
            _advanceTime = advanceTime;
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

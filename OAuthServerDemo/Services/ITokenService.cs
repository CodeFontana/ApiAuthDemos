namespace OAuthServerDemo.Services;

public interface ITokenService
{
    string CreateAccessToken(string clientId, IEnumerable<string> scopes);
}

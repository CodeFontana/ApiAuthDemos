namespace CombinedAuthDemo.Services;

public interface ITokenService
{
    string CreateTokenAsync(string username);
}
namespace JwtAuthDemo.Services;

public interface ITokenService
{
    string CreateTokenAsync(string username);
}
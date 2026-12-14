namespace CombinedAuthDemo.Authentication.ApiKeyAuth;

public interface IApiKeyAuthenticationService
{
    Task<bool> IsValidAsync(string headerName, string apiKey);
}

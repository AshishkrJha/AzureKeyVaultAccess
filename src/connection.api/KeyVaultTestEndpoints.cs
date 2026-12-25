using Azure;
using Azure.Security.KeyVault.Secrets;
namespace connection.api;
using Microsoft.AspNetCore.Http.HttpResults;

public record SecretRequest(string Value);
public sealed record SecretResponse(string Name, string Value);

public static class KeyVaultTestEndpoints
{
    public static void MapKeyVaultTestEndpoints(this WebApplication app)
    {
        var group = app.MapGroup("/dev/secrets")
                         .RequireAuthorization("SecretsRead")
                            .WithTags("Secrets");

        if (app.Environment.IsDevelopment())
        {
            group.AllowAnonymous();
        }
        else
        {
            group.RequireAuthorization();
        }
        // Turn Key Vault errors (403, 404, 409) into clear responses
        group.AddEndpointFilter(async (context, next) =>
        {
            try
            {
                return await next(context);
            }
            catch (RequestFailedException ex)
            {
                return Results.Problem(
                    title: ex.ErrorCode ?? "Key Vault request failed",
                    statusCode: ex.Status >= 400 ? ex.Status : 502);
            }
        });

        // Set: creates the secret, or a new version if it exists
        group.MapPut("/{name}", async (
            string name, SecretRequest request, SecretClient client, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(request.Value))
                return Results.BadRequest("Value is required.");

            KeyVaultSecret secret = await client.SetSecretAsync(name, request.Value, ct);
            return Results.Ok(new { secret.Name, secret.Properties.Version });
        });

        // Get
        group.MapGet("/{name}", async Task<Results<Ok<SecretResponse>, NotFound, ProblemHttpResult>> (
            string name, SecretClient client,HttpContext httpContext, CancellationToken ct) =>
        {
            httpContext.Response.Headers.CacheControl = "no-store";

            try
            {
                Response<KeyVaultSecret> response = await client.GetSecretAsync(name, cancellationToken: ct);
                KeyVaultSecret secret = response.Value;

                return TypedResults.Ok(new SecretResponse(secret.Name, secret.Value));
            }
            catch (RequestFailedException ex) when (ex.Status == 404)
            {
                return TypedResults.NotFound();
            }
            catch (RequestFailedException ex)
            {
                return TypedResults.Problem(
                    title: "Key Vault request failed",
                    statusCode: ex.Status is >= 400 and < 600
                        ? ex.Status
                        : StatusCodes.Status502BadGateway);
            }
            })
            .WithName("GetSecretByName")
            .WithSummary("Gets a secret by name.")
            .Produces(StatusCodes.Status401Unauthorized)
            .Produces(StatusCodes.Status403Forbidden);

        // Delete: the secret can still be recovered
        group.MapDelete("/{name}", async (
            string name, SecretClient client, CancellationToken ct) =>
        {
            var operation = await client.StartDeleteSecretAsync(name, ct);
            await operation.WaitForCompletionAsync(ct);
            return Results.Ok(new { Name = name, Status = "Deleted" });
        });

        // Purge: permanent, and only works after Delete
        group.MapDelete("/{name}/purge", async (
            string name, SecretClient client, CancellationToken ct) =>
        {
            await client.PurgeDeletedSecretAsync(name, ct);
            return Results.Ok(new { Name = name, Status = "Purge requested" });
        });
    }
}
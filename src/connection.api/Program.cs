using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Scalar.AspNetCore;
using Microsoft.AspNetCore.Authentication.JwtBearer;

using connection.api;

var builder = WebApplication.CreateBuilder(args);

var vaultUri = builder.Configuration["KeyVault:Uri"]
    ?? throw new InvalidOperationException("KeyVault:Uri is missing.");

// Your PC: your Azure login. Azure VM: its managed identity.
TokenCredential credential = builder.Environment.IsDevelopment()
    ? new DefaultAzureCredential()
    : new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned);

// One shared client for the whole app
builder.Services.AddSingleton(new SecretClient(new Uri(vaultUri), credential));

builder.Services.AddOpenApi();

builder.Services
    .AddAuthentication(JwtBearerDefaults.AuthenticationScheme)
    .AddJwtBearer(options =>
    {
        options.Authority = "https://microsoftonline.com<tenant-id>/v2.0";
        options.Audience = "<api-client-id-or-app-id-uri>";
    });
/*
 .AddJwtBearer(options =>
    {
        options.Authority = builder.Configuration["EntraId:Authority"];
        options.Audience = builder.Configuration["EntraId:Audience"];
        options.MapInboundClaims = false;
    });
 */

builder.Services.AddAuthorization(options =>
{
    options.AddPolicy("SecretsRead", policy =>
        policy.RequireAuthenticatedUser());
});



var app = builder.Build();
app.UseHttpsRedirection();


app.UseAuthentication();
app.UseAuthorization();

// These endpoints exist only in Development
if (app.Environment.IsDevelopment())
{
    app.MapKeyVaultTestEndpoints();
    app.MapOpenApi();
    app.MapScalarApiReference();
}



app.Run();
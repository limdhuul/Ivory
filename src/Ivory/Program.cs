var builder = WebApplication.CreateBuilder(args);


var app = builder.Build();


if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");
    app.UseHsts();
}

app.UseHttpsRedirection();

app.Use(async (context, next) =>
{
    if (context.Request.Path.StartsWithSegments("/auth/token")) // TODO: adjust with effective token endpoint segments
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }
    else if (context.Request.Path.StartsWithSegments("/static"))
    {
        context.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
    }

    context.Response.Headers.XContentTypeOptions = "nosniff";

    await next();
});


var authGroup = app.MapGroup("/auth");
authGroup.MapPost("/token", async (HttpContext context) =>
{
    try
    {
        var form = await context.Request.ReadFormAsync();

        var grantType = form["grant_type"].ToString().Trim().ToLower();

        if (string.IsNullOrWhiteSpace(grantType))
            return Results.BadRequest(OAuthError("invalid_request", "Missing 'grant_type' parameter."));

        return grantType switch
        {
            _ => Results.BadRequest(new { error = "unsupported_grant_type", error_description = $"The grant_type '{grantType}' is not supported." })
            _ => Results.BadRequest(OAuthError("unsupported_grant_type", $"The grant_type '{grantType}' is not supported."))
        };
    }
    catch
    {
        return Results.Problem(
            detail: "An unexpected error occurred.",
            statusCode: 500,
            title: "server_error"
        );
    }
});


app.Run();

static object OAuthError(string code, string description) => new
{
    error = code,
    error_description = description
};
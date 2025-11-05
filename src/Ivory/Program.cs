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
    await next();

    if (context.Request.Path.StartsWithSegments("/connect/token")) // TODO: adjust with effective token endpoint segments
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.Pragma = "no-cache";
    }
    else if (context.Request.Path.StartsWithSegments("/static"))
    {
        context.Response.Headers.CacheControl = "public, max-age=31536000, immutable";
    }

    context.Response.Headers.XContentTypeOptions = "nosniff";
});



app.MapGet("/hello", () => "Hello world!");


app.Run();

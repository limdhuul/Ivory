var builder = WebApplication.CreateBuilder(args);


var app = builder.Build();


if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/error");
    app.UseHsts();
}

app.UseHttpsRedirection();

app.MapGet("/hello", () => "Hello world!");


app.Run();

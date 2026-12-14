
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Antiforgery;
using System.Security.Claims;

var builder = WebApplication.CreateBuilder(args);

// Configuración de autenticación
builder.Services.AddAuthentication(
    CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(options =>
    {
        options.Cookie.Name = "LoginSesion";
        options.Cookie.HttpOnly = true;
        options.Cookie.SecurePolicy =
            CookieSecurePolicy.SameAsRequest;
        options.Cookie.SameSite = SameSiteMode.Lax;

        options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
        options.SlidingExpiration = true;

        options.Events.OnRedirectToLogin = context =>
        {
            context.Response.StatusCode = 401;
            return Task.CompletedTask;
        };
    });

builder.Services.AddAuthorization();

// Protección CSRF
builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "X-XSRF-TOKEN";
    options.Cookie.Name = "XSRF-TOKEN";
    options.Cookie.HttpOnly = false;
    options.Cookie.SameSite = SameSiteMode.Lax;
    options.Cookie.SecurePolicy =
        CookieSecurePolicy.SameAsRequest;
});

var app = builder.Build();

app.UseAuthentication();
app.UseAuthorization();

// Obtener token CSRF
app.MapGet("/api/auth/csrf", (
    HttpContext context,
    IAntiforgery antiforgery) =>
{
    antiforgery.GetAndStoreTokens(context);

    return Results.Ok(new
    {
        mensaje = "Token CSRF generado"
    });
});

// Iniciar sesión
app.MapPost("/api/auth/login", async (
    HttpContext context,
    IAntiforgery antiforgery,
    LoginRequest request) =>
{
    try
    {
        await antiforgery.ValidateRequestAsync(context);
    }
    catch (AntiforgeryValidationException)
    {
        return Results.BadRequest(new
        {
            mensaje = "Token CSRF inválido"
        });
    }

    if (request.Usuario != "admin" ||
        request.Password != "123456")
    {
        return Results.Unauthorized();
    }

    var claims = new[]
    {
        new Claim(ClaimTypes.Name, request.Usuario)
    };

    var identity = new ClaimsIdentity(
        claims,
        CookieAuthenticationDefaults.AuthenticationScheme
    );

    var principal = new ClaimsPrincipal(identity);

    await context.SignInAsync(
        CookieAuthenticationDefaults.AuthenticationScheme,
        principal
    );

    return Results.Ok(new
    {
        mensaje = "Login exitoso",
        usuario = request.Usuario
    });
});

// Verificar sesión
app.MapGet("/api/auth/me", (HttpContext context) =>
{
    return Results.Ok(new
    {
        autenticado = true,
        usuario = context.User.Identity?.Name
    });
}).RequireAuthorization();

// Cerrar sesión
app.MapPost("/api/auth/logout", async (
    HttpContext context,
    IAntiforgery antiforgery) =>
{
    try
    {
        await antiforgery.ValidateRequestAsync(context);
    }
    catch (AntiforgeryValidationException)
    {
        return Results.BadRequest(new
        {
            mensaje = "Token CSRF inválido"
        });
    }

    await context.SignOutAsync(
        CookieAuthenticationDefaults.AuthenticationScheme
    );

    return Results.Ok(new
    {
        mensaje = "Sesión cerrada correctamente"
    });
}).RequireAuthorization();

app.Run();

record LoginRequest(string Usuario, string Password);

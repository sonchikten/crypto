using CryptoCourse.Server;

var builder = WebApplication.CreateBuilder(args); //создает строителя приложения Kestrel 
builder.WebHost.ConfigureKestrel(o => o.Limits.MaxRequestBodySize = 1L << 30); // до 1 ГБ на файл

string dataDir = builder.Configuration["DataDir"] ?? Path.Combine(Directory.GetCurrentDirectory(), "ServerData"); //dotnet run --project Server --DataDir=/MyCustomPath
Directory.CreateDirectory(dataDir);

builder.Services.AddSingleton(new UserStore(Path.Combine(dataDir, "users.json"))); //создаем для нашего приложения по одному экземпляру этих классов, эти объекты кладутся в специальный контейнер DI Container 
builder.Services.AddSingleton(new FileStorage(Path.Combine(dataDir, "storage")));
builder.Services.AddSingleton<TokenStore>(); //имеет конструктор без параметров (ему не нужен путь)

var app = builder.Build();  

app.MapPost("/api/register", async (CredentialsDto dto, UserStore users) =>
{
    if (string.IsNullOrEmpty(dto.Login) || dto.Password is null)
        return Results.BadRequest(new ErrorDto("Укажите логин и пароль."));

    return await users.RegisterAsync(dto.Login, dto.Password) switch
    {
        RegisterResult.Ok => Results.Ok(new { message = "Пользователь зарегистрирован." }),
        RegisterResult.LoginTaken => Results.Conflict(new ErrorDto("Такой логин уже занят.")), //409
        RegisterResult.InvalidLogin => Results.BadRequest(new ErrorDto("Логин: 3–32 символа (латиница, цифры, _ . -).")), //400
        _ => Results.BadRequest(new ErrorDto("Пароль должен содержать не менее 6 символов."))
    };
});

app.MapPost("/api/login", async (CredentialsDto dto, UserStore users, TokenStore tokens) =>
{
    if (string.IsNullOrEmpty(dto.Login) || dto.Password is null)
        return Results.BadRequest(new ErrorDto("Укажите логин и пароль."));

    var user = await users.ValidateAsync(dto.Login, dto.Password);
    if (user is null) return Results.Json(new ErrorDto("Неверный логин или пароль."), statusCode: 401);

    var (token, exp) = tokens.Issue(user.Id);
    return Results.Ok(new LoginResponse(token, exp));
});

app.MapGet("/api/files", async (HttpContext ctx, TokenStore tokens, FileStorage storage) => //HttpContext ctx содержит всю информацию о запросе. Через него можно прочитать заголовки (где лежит токен)
{
    if (Auth(ctx, tokens) is not { } uid) return Unauthorized();
    return Results.Ok(await storage.ListAsync(uid));
});

app.MapPut("/api/files", async (HttpContext ctx, TokenStore tokens, FileStorage storage, string? path, bool? overwrite) => 
{
    if (Auth(ctx, tokens) is not { } uid) return Unauthorized();
    string? vpath = FileStorage.Normalize(path);
    if (vpath is null) return Results.BadRequest(new ErrorDto("Недопустимый путь к файлу."));
    if (storage.Exists(uid, vpath) && overwrite != true)
        return Results.Conflict(new ErrorDto("Файл с таким путём уже существует."));

    await storage.SaveAsync(uid, vpath, ctx.Request.Body, ctx.RequestAborted);
    return Results.Ok(new { message = "Файл сохранён.", path = vpath });
});

app.MapGet("/api/files/content", (HttpContext ctx, TokenStore tokens, FileStorage storage, string? path) => //скачивание файла
{
    if (Auth(ctx, tokens) is not { } uid) return Unauthorized();
    string? vpath = FileStorage.Normalize(path);
    if (vpath is null) return Results.BadRequest(new ErrorDto("Недопустимый путь к файлу."));
    var stream = storage.OpenRead(uid, vpath);
    return stream is null
        ? Results.NotFound(new ErrorDto("Файл не найден."))
        : Results.Stream(stream, "application/octet-stream");
});

app.MapDelete("/api/files", (HttpContext ctx, TokenStore tokens, FileStorage storage, string? path) =>
{
    if (Auth(ctx, tokens) is not { } uid) return Unauthorized();
    string? vpath = FileStorage.Normalize(path);
    if (vpath is null) return Results.BadRequest(new ErrorDto("Недопустимый путь к файлу."));
    return storage.Delete(uid, vpath)
        ? Results.Ok(new { message = "Файл удалён." })
        : Results.NotFound(new ErrorDto("Файл не найден."));
});

Console.WriteLine($"Каталог данных сервера: {dataDir}");
app.Run();

static string? Auth(HttpContext ctx, TokenStore tokens)
{
    string header = ctx.Request.Headers.Authorization.ToString();
    const string prefix = "Bearer ";
    return header.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
        ? tokens.Validate(header[prefix.Length..].Trim())
        : null;
}

static IResult Unauthorized() => Results.Json(new ErrorDto("Требуется авторизация (токен недействителен или истёк)."), statusCode: 401);

record CredentialsDto(string? Login, string? Password);
record LoginResponse(string Token, DateTime ExpiresAtUtc);
record ErrorDto(string Error);

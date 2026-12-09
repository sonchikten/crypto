using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace CryptoCourse.Client;

public sealed record FileEntry(string Path, long Size);
public sealed record LoginResponse(string Token, DateTime ExpiresAtUtc);
public sealed record ErrorDto(string? Error);

public sealed class ApiException : Exception
{
    public HttpStatusCode Status { get; } //стандартное перечисление enum всех HTTP статусов, которые есть в мире
    public ApiException(HttpStatusCode status, string message) : base(message) => Status = status; //base(message) - сначала вызываем конструктор базового класса, чтобы значть текст ошибки, а нашл класс еще и добавляет статус HTTP запроса
}

public sealed class ApiClient : IDisposable // IDisposable - у класса есть метод Disposable() для очистки ресурсов - в данном случае закрытия сетевых соединений
{
    private readonly HttpClient _http;  
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

    public string? Token { get; private set; }
    public string? Login { get; private set; }
    public bool IsAuthorized => Token is not null;

    public ApiClient(string baseUrl)  
    {
        _http = new HttpClient { BaseAddress = new Uri(baseUrl.TrimEnd('/') + "/"), Timeout = TimeSpan.FromMinutes(10) }; //Timeout - время ожидания ответа от сервера
    }

    public async Task RegisterAsync(string login, string password)
    {
        using var resp = await SendAsync(() => _http.PostAsJsonAsync("api/register", new { login, password }, Json));
        await EnsureOkAsync(resp);
    }

    public async Task LoginAsync(string login, string password)
    {
        using var resp = await SendAsync(() => _http.PostAsJsonAsync("api/login", new { login, password }, Json));
        await EnsureOkAsync(resp);
        var r = await resp.Content.ReadFromJsonAsync<LoginResponse>(Json);
        Token = r!.Token;
        Login = login;
    }

    public void Logout() { Token = null; Login = null; }

    public async Task<List<FileEntry>> ListFilesAsync()
    {
        using var resp = await SendAsync(() => _http.SendAsync(Auth(HttpMethod.Get, "api/files")));
        await EnsureOkAsync(resp);
        return await resp.Content.ReadFromJsonAsync<List<FileEntry>>(Json) ?? new();
    }

    public async Task UploadAsync(string remotePath, byte[] encrypted, bool overwrite)
    {
        using var resp = await SendAsync(() =>
        {
            var req = Auth(HttpMethod.Put, $"api/files?path={Uri.EscapeDataString(remotePath)}&overwrite={overwrite.ToString().ToLowerInvariant()}");
            req.Content = new ByteArrayContent(encrypted);
            req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            return _http.SendAsync(req); //встроенный метод класса HttpClient
        });
        await EnsureOkAsync(resp);
    }

    public async Task<byte[]> DownloadAsync(string remotePath)
    {
        using var resp = await SendAsync(() => _http.SendAsync(Auth(HttpMethod.Get, $"api/files/content?path={Uri.EscapeDataString(remotePath)}")));
        await EnsureOkAsync(resp);
        return await resp.Content.ReadAsByteArrayAsync();
    }

    public async Task DeleteAsync(string remotePath)
    {
        using var resp = await SendAsync(() => _http.SendAsync(Auth(HttpMethod.Delete, $"api/files?path={Uri.EscapeDataString(remotePath)}")));
        await EnsureOkAsync(resp);
    }

    private HttpRequestMessage Auth(HttpMethod method, string url)   //HttpRequestMessage - позволяет собрать запрос по частям, главное + заголовки + тело 
    {
        var req = new HttpRequestMessage(method, url);
        if (Token is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", Token);
        return req;
    }

    private static async Task<HttpResponseMessage> SendAsync(Func<Task<HttpResponseMessage>> action)
    {
        try { return await action(); }
        catch (HttpRequestException)
        {
            throw new ApiException(0, "Не удалось соединиться с сервером. Проверьте адрес и что сервер запущен.");
        }
        catch (TaskCanceledException)
        {
            throw new ApiException(0, "Превышено время ожидания ответа сервера.");
        }
    }

    private static async Task EnsureOkAsync(HttpResponseMessage resp)
    {
        if (resp.IsSuccessStatusCode) return;
        string msg;
        try { msg = (await resp.Content.ReadFromJsonAsync<ErrorDto>(Json))?.Error ?? ""; }
        catch { msg = ""; } //если при чтении json произошла ошибка
        if (string.IsNullOrWhiteSpace(msg)) msg = $"Ошибка сервера: {(int)resp.StatusCode} {resp.ReasonPhrase}";
        throw new ApiException(resp.StatusCode, msg);
    }

    public void Dispose() => _http.Dispose(); //вызывается через using
}

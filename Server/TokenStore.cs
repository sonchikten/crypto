using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace CryptoCourse.Server;

public sealed class TokenStore
{
    private readonly ConcurrentDictionary<string, (string UserId, DateTime Expires)> _tokens = new();
    public static readonly TimeSpan Lifetime = TimeSpan.FromHours(2);

    public (string Token, DateTime Expires) Issue(string userId) //выдача токена, вызывается, когда пользователь успешно ввел логин и пароль 
    {
        string token = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)) //RandomNumberGenerator - генерирует 256 случайных байтов
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        var exp = DateTime.UtcNow + Lifetime;
        _tokens[token] = (userId, exp);
        return (token, exp);
    }

    public string? Validate(string token) //проверка токена вызывается при каждом защищенном запросе 
    {
        if (!_tokens.TryGetValue(token, out var t)) return null;
        if (t.Expires < DateTime.UtcNow)
        {
            _tokens.TryRemove(token, out _); //out _ - означает, что нам не нужно значение, которое возвращает TryRemove, просто удали токен из словаря 
            return null;
        }
        return t.UserId;
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace CryptoCourse.Server;

public sealed class UserRecord
{
    public string Id { get; set; } = "";
    public string Login { get; set; } = "";
    public string Salt { get; set; } = "";
    public string Hash { get; set; } = "";
    public int Iterations { get; set; }
}

public enum RegisterResult { Ok, LoginTaken, InvalidLogin, WeakPassword }

public sealed partial class UserStore
{
    private const int Iterations = 100_000;
    private readonly string _path;
    private readonly SemaphoreSlim _lock = new(1, 1); //разрешает одному потоку войти одновременно
    private readonly Dictionary<string, UserRecord> _users = new(StringComparer.OrdinalIgnoreCase); //ключ - логин, значение - объект UserRecord, игнорировать регистр (SOFA, sofa, Sofa - одно и то же)
    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true }; //WriteIndented = true означает, что файл users.json будет сохранен с отступами и переносами строк 

    [GeneratedRegex("^[A-Za-z0-9_.-]{3,32}$")] //компилятор генерирует реализацию этого метода в другом (скрытом) файле, поэтому нужен partial class
    private static partial Regex LoginRegex();

    public UserStore(string path)
    {
        _path = path;
        if (File.Exists(path))
        {
            var list = JsonSerializer.Deserialize<List<UserRecord>>(File.ReadAllText(path)) ?? new(); //Deserialize превращает эту строку JSON в список объектов UserRecord
            foreach (var u in list) _users[u.Login] = u;
        }
    }

    public async Task<RegisterResult> RegisterAsync(string login, string password)
    {
        if (!LoginRegex().IsMatch(login)) return RegisterResult.InvalidLogin;
        if (password.Length < 6) return RegisterResult.WeakPassword;

        await _lock.WaitAsync(); //ждем асинхронно, пока замок освободится 
        try
        {
            if (_users.ContainsKey(login)) return RegisterResult.LoginTaken;

            byte[] salt = RandomNumberGenerator.GetBytes(16);
            var rec = new UserRecord
            {
                Id = Guid.NewGuid().ToString("N"), //генерирует уникальный 128-битный идентификатор, превращает его в строку без дефисов("N")
                Login = login,
                Salt = Convert.ToBase64String(salt),
                Iterations = Iterations,
                Hash = Convert.ToBase64String(HashPassword(password, salt, Iterations))
            };
            _users[login] = rec;
            await File.WriteAllTextAsync(_path, JsonSerializer.Serialize(_users.Values.ToList(), Json));
            return RegisterResult.Ok;
        }
        finally { _lock.Release(); }
    }

    public async Task<UserRecord?> ValidateAsync(string login, string password)  
    {
        UserRecord? rec;
        await _lock.WaitAsync();
        try { _users.TryGetValue(login, out rec); }
        finally { _lock.Release(); }

        //хеш считаем и для несуществующего логина — чтобы не выдавать наличие пользователя по времени ответа.
        byte[] salt = rec is null ? new byte[16] : Convert.FromBase64String(rec.Salt);
        int iter = rec?.Iterations ?? Iterations;
        byte[] actual = await Task.Run(() => HashPassword(password, salt, iter));

        if (rec is null) return null;
        return CryptographicOperations.FixedTimeEquals(actual, Convert.FromBase64String(rec.Hash)) ? rec : null; //FixedTimeEquals - сравнение с фиксированным временем - то ест ьпроверяет все байты, даже если раньше уже где-то есть несовпадение - защита от атак 
    }

    private static byte[] HashPassword(string password, byte[] salt, int iterations) =>
        Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(password), salt, iterations, HashAlgorithmName.SHA256, 32);
}

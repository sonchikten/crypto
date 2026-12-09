using System.Net;
using System.Text;
using Lab.Crypto;
using Lab.Streaming;
using CryptoCourse.Client;

Console.OutputEncoding = Encoding.UTF8;
Console.InputEncoding = Encoding.UTF8;

string url = args.Length > 0 ? args[0] : "http://localhost:5000";
using var api = new ApiClient(url);

Console.WriteLine("Защищённое файловое хранилище (Camellia / RC5)");
Console.WriteLine($"Сервер: {url}");

while (true)
{
    Console.WriteLine();
    Console.WriteLine(api.IsAuthorized ? $"Пользователь: {api.Login}" : "Пользователь: не авторизован");
    Console.WriteLine("1. Регистрация");
    Console.WriteLine("2. Авторизация");
    Console.WriteLine("3. Список моих файлов");
    Console.WriteLine("4. Загрузить файл на сервер");
    Console.WriteLine("5. Скачать файл с сервера");
    Console.WriteLine("6. Удалить файл на сервере");
    Console.WriteLine("7. Выйти из учётной записи");
    Console.WriteLine("0. Выход");
    Console.Write("Выбор: ");

    string? choice = Console.ReadLine()?.Trim();
    if (choice is null) break;

    try
    {
        switch (choice)
        {
            case "1": await RegisterAsync(); break;
            case "2": await LoginAsync(); break;
            case "3": await ListAsync(); break;
            case "4": await UploadAsync(); break;
            case "5": await DownloadAsync(); break;
            case "6": await DeleteAsync(); break;
            case "7": api.Logout(); Console.WriteLine("Вы вышли из учётной записи."); break;
            case "0": return;
            default: Console.WriteLine("Неизвестный пункт меню."); break;
        }
    }
    catch (ApiException ex)
    {
        Error($"Ошибка: {ex.Message}");
        if (ex.Status == HttpStatusCode.Unauthorized) api.Logout();
    }
    catch (InvalidDataException ex) { Error($"Ошибка расшифрования: {ex.Message}"); }
    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
    {
        Error($"Ошибка работы с файлом: {ex.Message}");
    }
    catch (Exception ex) { Error($"Непредвиденная ошибка: {ex.Message}"); }
}

async Task RegisterAsync()
{
    string login = Prompt("Логин (3–32 символа: латиница, цифры, _ . -): ");
    string password = ReadSecret("Пароль (не менее 6 символов): ");
    string repeat = ReadSecret("Повторите пароль: ");
    if (password != repeat) { Error("Пароли не совпадают."); return; }
    await api.RegisterAsync(login, password);
    Ok("Регистрация выполнена. Теперь авторизуйтесь (пункт 2).");
}

async Task LoginAsync()
{
    string login = Prompt("Логин: ");
    string password = ReadSecret("Пароль: ");
    await api.LoginAsync(login, password);
    Ok($"Вход выполнен: {login}.");
}

async Task ListAsync()
{
    RequireAuth();
    var files = await api.ListFilesAsync();
    if (files.Count == 0) { Console.WriteLine("На сервере пока нет файлов."); return; }
    Console.WriteLine($"{"Путь",-60} {"Размер, байт",15}");
    foreach (var f in files) Console.WriteLine($"{f.Path,-60} {f.Size,15:N0}");
}

async Task UploadAsync()
{
    RequireAuth();
    string local = Unquote(Prompt("Путь к локальному файлу: "));
    if (!File.Exists(local)) { Error("Локальный файл не найден."); return; }

    string defaultRemote = "/" + Path.GetFileName(local);
    string remote = Prompt($"Путь на сервере [{defaultRemote}]: ", allowEmpty: true);
    if (remote.Length == 0) remote = defaultRemote;

    var algo = ChooseAlgorithm();
    var mode = ChooseMode();
    var padding = ChoosePadding();
    int wordSize = ChooseWordSize(algo);
    int keyLength = ChooseKeyLength(algo);
    int rounds = ChooseRounds(algo, keyLength);
    string key = ReadSecret("Ключ (парольная фраза для шифрования файла): ");
    if (key.Length == 0) { Error("Ключ не может быть пустым."); return; }

    byte[] plain = await File.ReadAllBytesAsync(local);
    if (plain.Length == 0 && padding == PaddingMode.Zeros)
    {
        Error("Набивка Zeros не поддерживает пустой файл. Выберите другую набивку.");
        return;
    }

    Console.WriteLine("Шифрование...");

    byte[] encrypted = await Task.Run(() =>
        FileCodec.Encrypt(plain, key, algo, mode, padding, keyLength, rounds, wordSize));
    try
    {
        await api.UploadAsync(remote, encrypted, overwrite: false);
    }
    catch (ApiException ex) when (ex.Status == HttpStatusCode.Conflict)
    {
        if (!Confirm("Файл с таким путём уже существует. Перезаписать?")) { Console.WriteLine("Отменено."); return; }
        await api.UploadAsync(remote, encrypted, overwrite: true);
    }
    Ok($"Файл загружен: {algo}, {mode}, {padding} ({plain.Length:N0} байт -> {encrypted.Length:N0} байт на сервере).");
}

async Task DownloadAsync()
{
    RequireAuth();
    string remote = Prompt("Путь файла на сервере (см. пункт 3): ");
    string name = Path.GetFileName(remote.Replace('\\', '/'));
    string defaultLocal = Path.Combine(Directory.GetCurrentDirectory(), name);
    string local = Unquote(Prompt($"Куда сохранить [{defaultLocal}]: ", allowEmpty: true));
    if (local.Length == 0) local = defaultLocal;
    if (Directory.Exists(local)) local = Path.Combine(local, name);
    if (File.Exists(local) && !Confirm("Локальный файл уже существует. Перезаписать?")) { Console.WriteLine("Отменено."); return; }

    string key = ReadSecret("Ключ (парольная фраза, использованная при загрузке): ");

    Console.WriteLine("Загрузка с сервера...");
    byte[] encrypted = await api.DownloadAsync(remote);
    Console.WriteLine("Расшифрование...");

    byte[] plain = await Task.Run(() =>
        FileCodec.Decrypt(encrypted, key, out _, out _, out _, out _, out _, out _));

    string? dir = Path.GetDirectoryName(Path.GetFullPath(local));
    if (dir is not null) Directory.CreateDirectory(dir);
    await File.WriteAllBytesAsync(local, plain);
    Ok($"Файл сохранён: {local} ({plain.Length:N0} байт).");
}

async Task DeleteAsync()
{
    RequireAuth();
    string remote = Prompt("Путь файла на сервере: ");
    if (!Confirm($"Удалить {remote}?")) { Console.WriteLine("Отменено."); return; }
    await api.DeleteAsync(remote);
    Ok("Файл удалён.");
}

void RequireAuth()
{
    if (!api.IsAuthorized) throw new ApiException(HttpStatusCode.Unauthorized, "Сначала авторизуйтесь (пункт 2).");
}

CipherAlgorithm ChooseAlgorithm()
{
    while (true)
    {
        Console.WriteLine("Алгоритм:");
        Console.WriteLine("1 — Camellia (выбор ключа 128/192/256 бит)");
        Console.WriteLine("2 — RC5 (выбор размера слова, числа раундов и длины ключа)");
        string s = Prompt("Выбор [1]: ", allowEmpty: true);
        if (s is "" or "1") return CipherAlgorithm.Camellia;
        if (s == "2") return CipherAlgorithm.RC5;
        Console.WriteLine("Введите 1 или 2.");
    }
}

EncryptionMode ChooseMode()
{
    var modes = new[] { EncryptionMode.CBC, EncryptionMode.ECB, EncryptionMode.PCBC,
                        EncryptionMode.CFB, EncryptionMode.OFB, EncryptionMode.CTR, EncryptionMode.RandomDelta};
    while (true)
    {
        Console.WriteLine("Режим: " + string.Join(", ", modes.Select((m, i) => $"{i + 1} — {m}")));
        string s = Prompt("Выбор [1]: ", allowEmpty: true);
        if (s == "") return modes[0];
        if (int.TryParse(s, out int n) && n >= 1 && n <= modes.Length) return modes[n - 1];
        Console.WriteLine($"Введите число от 1 до {modes.Length}.");
    }
}

PaddingMode ChoosePadding()
{
    // zeros не предлагаем: теряет концевые нули и не работает с пустым файлом.
    var paddings = new[] { PaddingMode.PKCS7, PaddingMode.ANSIX923, PaddingMode.ISO10126 };
    while (true)
    {
        Console.WriteLine("Набивка: " + string.Join(", ",
            paddings.Select((p, i) => $"{i + 1} — {p}")));
        string s = Prompt("Выбор [1]: ", allowEmpty: true);
        if (s == "") return paddings[0];
        if (int.TryParse(s, out int n) && n >= 1 && n <= paddings.Length)
            return paddings[n - 1];
        Console.WriteLine($"Введите число от 1 до {paddings.Length}.");
    }
}

int ChooseKeyLength(CipherAlgorithm algo)
{
    if (algo == CipherAlgorithm.Camellia)
    {
        while (true)
        {
            Console.WriteLine("Длина ключа Camellia: 1 — 128 бит (16 байт), 2 — 192 бита (24 байта), 3 — 256 бит (32 байта)");
            string s = Prompt("Выбор [3]: ", allowEmpty: true);
            if (s is "" or "3") return 32;
            if (s == "1") return 16;
            if (s == "2") return 24;
            Console.WriteLine("Введите 1, 2 или 3.");
        }
    }
    else
    {
        while (true)
        {
            Console.WriteLine("Длина ключа RC5 (от 1 до 255 байт):");
            string s = Prompt("Введите длину [16]: ", allowEmpty: true);
            if (s == "") return 16;
            if (int.TryParse(s, out int n) && n >= 1 && n <= 255) return n;
            Console.WriteLine("Введите число от 1 до 255.");
        }
    }
}

int ChooseRounds(CipherAlgorithm algo, int keyLength)
{
    if (algo == CipherAlgorithm.Camellia)
    {
        return keyLength switch
        {
            16 => 18, // 128 бит
            24 => 24, // 192 бита
            32 => 24, // 256 бит
            _ => 24
        };
    }

    while (true)
    {
        Console.WriteLine("Число раундов RC5 (от 0 до 255):");
        string s = Prompt("Введите число раундов [12]: ", allowEmpty: true);
        if (s == "") return 12;
        if (int.TryParse(s, out int n) && n >= 0 && n <= 255) return n;
        Console.WriteLine("Введите число от 0 до 255.");
    }
}

int ChooseWordSize(CipherAlgorithm algo)
{
    if (algo != CipherAlgorithm.RC5) return 0;   // для Camellia не используется
    while (true)
    {
        Console.WriteLine("Размер слова RC5 (w): 1 — 16 бит (блок 32 бита), 2 — 32 бита (блок 64 бита), 3 — 64 бита (блок 128 бит)");
        string s = Prompt("Выбор [2]: ", allowEmpty: true);
        if (s is "" or "2") return 32;
        if (s == "1") return 16;
        if (s == "3") return 64;
        Console.WriteLine("Введите 1, 2 или 3.");
    }
}

string Prompt(string text, bool allowEmpty = false)
{
    while (true)
    {
        Console.Write(text);
        string s = (Console.ReadLine() ?? "").Trim(); //с ?? тип становится string (non-nullable)
        if (s.Length > 0 || allowEmpty) return s;
        Console.WriteLine("Значение не может быть пустым.");
    }
}

bool Confirm(string question)
{
    Console.Write($"{question} (y/n): ");
    string s = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
    return s is "y" or "yes" or "д" or "да";
}

string Unquote(string s) => s.Trim().Trim('"');

string ReadSecret(string text)
{
    Console.Write(text);
    if (Console.IsInputRedirected) return Console.ReadLine() ?? "";
    var sb = new StringBuilder();
    while (true)
    {
        var k = Console.ReadKey(intercept: true); //читатет одно нажатие клавиши, возвращает ConsoleKeyInfo — структуру с информацией: какая клавиша (Key), какой символ (KeyChar), были ли модификаторы (Shift, Alt, Ctrl)
        if (k.Key == ConsoleKey.Enter) { Console.WriteLine(); return sb.ToString(); } //intercept: true — символ не отображается на экране, и при этом enter не делает перевода строки сам 
        if (k.Key == ConsoleKey.Backspace) { if (sb.Length > 0) sb.Length--; }
        else if (!char.IsControl(k.KeyChar)) sb.Append(k.KeyChar);
    }
}

void Ok(string s) { Console.ForegroundColor = ConsoleColor.Green; Console.WriteLine(s); Console.ResetColor(); }
void Error(string s) { Console.ForegroundColor = ConsoleColor.Red; Console.WriteLine(s); Console.ResetColor(); }
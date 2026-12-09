namespace CryptoCourse.Server;

public sealed record FileEntry(string Path, long Size);


public sealed class FileStorage
{
    private readonly string _root; //абсолютный путь к папке, где хранятся все файлы
    public FileStorage(string root) { _root = Path.GetFullPath(root); Directory.CreateDirectory(_root); } //GetFullPath - превращает относительный в абсолютный путь

    public static string? Normalize(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        var parts = path.Replace('\\', '/').Split('/', StringSplitOptions.RemoveEmptyEntries); //разбиваем по / и удаляем пустые куски 
        if (parts.Length == 0) return null;
        var invalid = Path.GetInvalidFileNameChars(); //массив символов, которые запрещены ОС в именах файлов
        foreach (var p in parts)
        {
            if (p is "." or ".." || p.Length > 100) return null;
            if (p.IndexOfAny(invalid) >= 0) return null;
            if (p.EndsWith('.') || p.EndsWith(' ')) return null;
        }
        string result = "/" + string.Join('/', parts);
        return result.Length > 240 ? null : result;
    }

    private string FilesDir(string userId) => Path.Combine(_root, userId, "files");
    private string TmpDir(string userId) => Path.Combine(_root, userId, "tmp"); //для временных файлов - для атомарной записи файлов (либо записан целиком, либо не записан вовсе)

    private string FullPath(string userId, string vpath) //vpath - виртуальный путь от пользователя 
    {
        string baseDir = Path.GetFullPath(FilesDir(userId));
        string full = Path.GetFullPath(Path.Combine(baseDir, vpath.TrimStart('/')));
        if (!full.StartsWith(baseDir + Path.DirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidOperationException("Недопустимый путь.");
        return full;
    }

    public bool Exists(string userId, string vpath) => File.Exists(FullPath(userId, vpath));

    public Task<List<FileEntry>> ListAsync(string userId) => Task.Run(() => //получение списка всех файлов пользователя 
    {
        var dir = FilesDir(userId);
        var result = new List<FileEntry>();
        if (!Directory.Exists(dir)) return result;
        foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories)) //Directory.EnumerateFiles() - перебирает все файлы в папке dir, * - искать файлы с любым именем и расширением, SearchOption.AllDirectories — рекурсивно заходить во все подпапки
        {
            string rel = Path.GetRelativePath(dir, f).Replace(Path.DirectorySeparatorChar, '/'); //GetRelativePath - превращает полный путь в путь относительно папки пользователя
            result.Add(new FileEntry("/" + rel, new FileInfo(f).Length)); //FileInfo(f) - представляет информацию о файле по пути f, этот объект получает доступ к метаданным файла
        }
        return result.OrderBy(e => e.Path, StringComparer.Ordinal).ToList();
    });

    public async Task SaveAsync(string userId, string vpath, Stream content, CancellationToken ct)   // CancellationToken ct - если клиент отключится во время загрузки, сервер получит сигнал и прервёт запись, чтобы не тратить ресурсы впустую
    {
        string target = FullPath(userId, vpath);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        Directory.CreateDirectory(TmpDir(userId));
        string tmp = Path.Combine(TmpDir(userId), Guid.NewGuid().ToString("N") + ".part");
        try
        {
            await using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None, 81920, useAsync: true)) //80 КБ
                await content.CopyToAsync(fs, ct); //копируем поток. берём данные из тела HTTP-запроса (от клиента) и записываем их в наш временный файл, прервется ct, если клиент отключится или с сервером что-то пойдет не так
            File.Move(tmp, target, overwrite: true);
        }
        finally
        {
            if (File.Exists(tmp)) File.Delete(tmp);
        }
    }

    public FileStream? OpenRead(string userId, string vpath)
    {
        string full = FullPath(userId, vpath);
        return File.Exists(full)
            ? new FileStream(full, FileMode.Open, FileAccess.Read, FileShare.Read, 81920, useAsync: true) //FileStream читает фал чанками 
            : null;
    }

    public bool Delete(string userId, string vpath)
    {
        string full = FullPath(userId, vpath);
        if (!File.Exists(full)) return false;
        File.Delete(full);
        string baseDir = Path.GetFullPath(FilesDir(userId));
        var dir = Path.GetDirectoryName(full);
        while (dir is not null && dir.Length > baseDir.Length && !Directory.EnumerateFileSystemEntries(dir).Any())
        {
            Directory.Delete(dir);
            dir = Path.GetDirectoryName(dir);
        }
        return true;
    }
}

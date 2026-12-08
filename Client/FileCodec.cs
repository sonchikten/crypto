using Lab.Crypto;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace Lab.Streaming;

public static class FileCodec
{
    private static readonly byte[] Magic = { (byte)'M', (byte)'Y', (byte)'A', (byte)'P' };
    private const int SaltLen = 16;
    private const int MacLen = 32;
    private const int Iterations = 200000;

    private static int GetBlockSize(CipherAlgorithm algo) => 
        algo == CipherAlgorithm.Camellia ? 16 : 8;

    public static byte[] Encrypt(byte[] plain, string passphrase, CipherAlgorithm algo, EncryptionMode mode, int keyLength, int rounds)
    {
        if (algo == CipherAlgorithm.Camellia && keyLength != 16 && keyLength != 24 && keyLength != 32)
            throw new ArgumentException("Camellia: ключ должен быть 16, 24 или 32 байта.");
        if (algo == CipherAlgorithm.RC5 && (keyLength < 1 || keyLength > 255))
            throw new ArgumentException("RC5: длина ключа от 1 до 255 байт.");
        if (algo == CipherAlgorithm.RC5 && (rounds < 0 || rounds > 255))
            throw new ArgumentException("RC5: число раундов от 0 до 255.");

        byte[] salt = RandomNumberGenerator.GetBytes(SaltLen);
        byte[] iv = SymmetricEncryptingContext.GenerateIv(algo);
        var (encKey, macKey) = DeriveKeys(passphrase, salt, keyLength);

        // Передаем rounds
        using var ctx = new SymmetricEncryptingContext(algo, encKey, rounds, mode, Lab.Crypto.PaddingMode.PKCS7, iv);
        byte[] ct = ctx.Encrypt(plain);

        // Заголовок: Magic(4) + algo(1) + mode(1) + keyLen(1) + rounds(1) + salt(16) + iv(8/16)
        int headerLen = Magic.Length + 4 + SaltLen + iv.Length; 
        var result = new byte[headerLen + MacLen + ct.Length];

        Magic.CopyTo(result, 0);           // [0..3] = "MYAP"
        result[4] = (byte)algo;            // [4] = алгоритм
        result[5] = (byte)mode;            // [5] = режим
        result[6] = (byte)keyLength;       // [6] = длина ключа
        result[7] = (byte)rounds;          // [7] = число раундов (НОВОЕ)
        
        salt.CopyTo(result, 8);            // [8..23] = соль
        iv.CopyTo(result, 8 + SaltLen);    // [24..] = IV
        ct.CopyTo(result, headerLen + MacLen); 

        ComputeMac(macKey, result, headerLen).CopyTo(result, headerLen);
        return result;
    }

    public static byte[] Decrypt(byte[] container, string passphrase, out CipherAlgorithm algo, out EncryptionMode mode, out int keyLength, out int rounds)
    {
        algo = default; mode = default; keyLength = 0; rounds = 0;

        if (container.Length < 8 || !container.AsSpan(0, 4).SequenceEqual(Magic))
            throw new InvalidDataException("Это не файл формата MYAP...");
        
        algo = (CipherAlgorithm)container[4];
        mode = (EncryptionMode)container[5];
        keyLength = container[6];
        rounds = container[7]; // Читаем раунды

        Console.WriteLine($"[ОТЛАДКА] Читаем из файла: Algo={algo}, Mode={mode}, KeyLength={keyLength}, Rounds={rounds}");
        Console.WriteLine($"[ОТЛАДКА] Длина файла: {container.Length}");

        if (!Enum.IsDefined(typeof(CipherAlgorithm), (int)algo) || !Enum.IsDefined(typeof(EncryptionMode), (int)mode))
            throw new InvalidDataException("Неизвестный алгоритм или режим...");

        int bs = GetBlockSize(algo);
        int headerLen = Magic.Length + 4 + SaltLen + bs;
        
        if (container.Length < headerLen + MacLen + bs)
            throw new InvalidDataException("Файл слишком короткий.");

        byte[] salt = container.AsSpan(8, SaltLen).ToArray();
        byte[] iv = container.AsSpan(8 + SaltLen, bs).ToArray();
        
        var (encKey, macKey) = DeriveKeys(passphrase, salt, keyLength);

        byte[] expected = ComputeMac(macKey, container, headerLen);
        if (!CryptographicOperations.FixedTimeEquals(expected, container.AsSpan(headerLen, MacLen)))
            throw new InvalidDataException("Неверный ключ или файл повреждён.");

        byte[] ct = container.AsSpan(headerLen + MacLen).ToArray();
        using var ctx = new SymmetricEncryptingContext(algo, encKey, rounds, mode, Lab.Crypto.PaddingMode.PKCS7, iv);
        return ctx.Decrypt(ct);
    }

    private static (byte[] enc, byte[] mac) DeriveKeys(string passphrase, byte[] salt, int keyLen)
    {
        // генерируем keyLen + 32 байт (первые keyLen - ключ шифра, последние 32 - ключ HMAC)
        byte[] material = Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(passphrase), salt, Iterations,
            HashAlgorithmName.SHA256, keyLen + 32);
        
        return (material[..keyLen], material[keyLen..]);
    }

    private static byte[] ComputeMac(byte[] macKey, byte[] container, int headerLen)
    {
        using var h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, macKey);
        h.AppendData(container, 0, headerLen);
        h.AppendData(container, headerLen + MacLen, container.Length - headerLen - MacLen);
        return h.GetHashAndReset();
    }
}
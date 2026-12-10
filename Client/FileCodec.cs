using Lab.Crypto;
using Lab.Streaming;
using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using PaddingMode = Lab.Crypto.PaddingMode;

namespace CryptoCourse.Client;

public static class FileCodec
{
    private static readonly byte[] Magic = { (byte)'M', (byte)'Y', (byte)'A', (byte)'P' };
    private const int FixedHeader = 10;  
    private const int SaltLen = 16;
    private const int MacLen = 32;
    private const int Iterations = 200000;

    private static int GetBlockSize(CipherAlgorithm algo, int wordSize) =>
        algo == CipherAlgorithm.Camellia ? 16 : wordSize / 4;

    public static byte[] Encrypt(byte[] plain, string passphrase, CipherAlgorithm algo,
        EncryptionMode mode, PaddingMode padding, int keyLength, int rounds, int wordSize)
    {
        if (algo == CipherAlgorithm.Camellia)
        {
            if (keyLength != 16 && keyLength != 24 && keyLength != 32)
                throw new ArgumentException("Camellia: ключ должен быть 16, 24 или 32 байта.");
            wordSize = 0;
        }
        else
        {
            if (keyLength < 1 || keyLength > 255)
                throw new ArgumentException("RC5: длина ключа от 1 до 255 байт.");
            if (rounds < 0 || rounds > 255)
                throw new ArgumentException("RC5: число раундов от 0 до 255.");
            if (wordSize is not (16 or 32 or 64))
                throw new ArgumentException("RC5: размер слова 16, 32 или 64 бита.");
        }

        // Zeros не поддерживает пустой файл и теряет концевые нули — запрещаем для файлового хранилища.
        if (padding == PaddingMode.Zeros && plain.Length == 0)
            throw new ArgumentException("Набивка Zeros не поддерживает пустой файл.");

        byte[] salt = RandomNumberGenerator.GetBytes(SaltLen);
        byte[] iv = SymmetricEncryptingContext.GenerateIv(algo, wordSize);
        var (encKey, macKey) = DeriveKeys(passphrase, salt, keyLength);

        using var ctx = new SymmetricEncryptingContext(algo, encKey, rounds, wordSize, mode, padding, iv);
        byte[] ct = ctx.Encrypt(plain);

        int headerLen = FixedHeader + SaltLen + iv.Length;
        var result = new byte[headerLen + MacLen + ct.Length];

        Magic.CopyTo(result, 0);               
        result[4] = (byte)algo;                
        result[5] = (byte)mode;                
        result[6] = (byte)keyLength;           
        result[7] = (byte)rounds;             
        result[8] = (byte)wordSize;           
        result[9] = (byte)padding;            
        salt.CopyTo(result, FixedHeader);                 
        iv.CopyTo(result, FixedHeader + SaltLen);         
        ct.CopyTo(result, headerLen + MacLen);

        ComputeMac(macKey, result, headerLen).CopyTo(result, headerLen);
        return result;
    }

    public static byte[] Decrypt(byte[] container, string passphrase, out CipherAlgorithm algo,
        out EncryptionMode mode, out PaddingMode padding, out int keyLength, out int rounds, out int wordSize)
    {
        algo = default; mode = default; padding = default; keyLength = 0; rounds = 0; wordSize = 0;

        if (container.Length < FixedHeader || !container.AsSpan(0, 4).SequenceEqual(Magic))
            throw new InvalidDataException("Это не файл формата MYAP.");

        algo = (CipherAlgorithm)container[4];
        mode = (EncryptionMode)container[5];
        keyLength = container[6];
        rounds = container[7];
        wordSize = container[8];
        padding = (PaddingMode)container[9];

        if (!Enum.IsDefined(typeof(CipherAlgorithm), (int)algo) || !Enum.IsDefined(typeof(EncryptionMode), (int)mode))
            throw new InvalidDataException("Неизвестный алгоритм или режим.");
        if (!Enum.IsDefined(typeof(PaddingMode), (int)padding))
            throw new InvalidDataException("Неизвестная схема набивки.");
        if (algo == CipherAlgorithm.Camellia && keyLength is not (16 or 24 or 32))
            throw new InvalidDataException("Некорректная длина ключа Camellia в заголовке.");
        if (algo == CipherAlgorithm.RC5 && wordSize is not (16 or 32 or 64))
            throw new InvalidDataException("Некорректный размер слова RC5 в заголовке.");

        int bs = GetBlockSize(algo, wordSize);
        int headerLen = FixedHeader + SaltLen + bs;

        if (container.Length < headerLen + MacLen + bs)
            throw new InvalidDataException("Файл слишком короткий.");

        byte[] salt = container.AsSpan(FixedHeader, SaltLen).ToArray();
        byte[] iv = container.AsSpan(FixedHeader + SaltLen, bs).ToArray();

        var (encKey, macKey) = DeriveKeys(passphrase, salt, keyLength);

        byte[] expected = ComputeMac(macKey, container, headerLen);
        if (!CryptographicOperations.FixedTimeEquals(expected, container.AsSpan(headerLen, MacLen)))
            throw new InvalidDataException("Неверный ключ или файл повреждён.");

        byte[] ct = container.AsSpan(headerLen + MacLen).ToArray();
        using var ctx = new SymmetricEncryptingContext(algo, encKey, rounds, wordSize, mode, padding, iv);
        return ctx.Decrypt(ct);
    }

    private static (byte[] enc, byte[] mac) DeriveKeys(string passphrase, byte[] salt, int keyLen)
    {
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
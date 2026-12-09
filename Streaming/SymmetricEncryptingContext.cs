using System;
using System.IO;
using System.Threading.Tasks;
using Lab.Crypto;

namespace Lab.Streaming;

public sealed class SymmetricEncryptingContext : IDisposable
{
    private readonly IBlockCipher _cipher;
    private readonly EncryptionMethod _mode;
    private readonly PaddingMethod _padding;
    private readonly int _blockSize;

    public int BlockSize => _blockSize;

    public SymmetricEncryptingContext(
        CipherAlgorithm algorithm,
        byte[] key,
        int rounds,
        int wordSize,                  //для Camellia игнорируется 
        EncryptionMode encryptionMode,
        PaddingMode paddingMode,
        byte[]? iv = null)
        : this(CreateCipher(algorithm, key, rounds, wordSize), encryptionMode, paddingMode, iv)
    {
    }

    public static IBlockCipher CreateCipher(CipherAlgorithm algorithm, byte[] key, int rounds, int wordSize) => algorithm switch
    {
        CipherAlgorithm.Camellia => new CamelliaBlockCipher(key),
        CipherAlgorithm.RC5 => new Rc5BlockCipher(key, rounds, wordSize),
        _ => throw new ArgumentException("Unknown algorithm")
    };

    public static byte[] GenerateIv(CipherAlgorithm algorithm, int wordSize) =>
        System.Security.Cryptography.RandomNumberGenerator.GetBytes(
            algorithm == CipherAlgorithm.Camellia ? 16 : wordSize / 4);


    public SymmetricEncryptingContext(
        IBlockCipher cipher,
        EncryptionMode encryptionMode,
        PaddingMode paddingMode,
        byte[]? iv = null)
    {
        _cipher = cipher;
        _blockSize = _cipher.BlockSize;

        _padding = paddingMode switch
        {
            PaddingMode.Zeros => new ZerosPadding(_blockSize),
            PaddingMode.ANSIX923 => new ANSIX923Padding(_blockSize),
            PaddingMode.PKCS7 => new PKCS7Padding(_blockSize),
            PaddingMode.ISO10126 => new ISO10126Padding(_blockSize),
            _ => throw new ArgumentException("Unknown padding mode")
        };

        _mode = encryptionMode switch
        {
            EncryptionMode.ECB => new ECBMode(_cipher),
            EncryptionMode.CBC => new CBCMode(_cipher, Require(iv)),
            EncryptionMode.PCBC => new PCBCMode(_cipher, Require(iv)),
            EncryptionMode.CFB => new CFBMode(_cipher, Require(iv)),
            EncryptionMode.OFB => new OFBMode(_cipher, Require(iv)),
            EncryptionMode.CTR => new CTRMode(_cipher, Require(iv)),
            EncryptionMode.RandomDelta => new RandomDeltaMode(_cipher, Require(iv)),
            _ => throw new ArgumentException("Unknown encryption mode")
        };

        if (iv is not null && iv.Length != _blockSize)
            throw new ArgumentException($"IV must be {_blockSize} bytes");
    }

    private byte[] Require(byte[]? iv)
    {
        if (iv is null) throw new ArgumentException("Mode requires IV");
        if (iv.Length != _blockSize) throw new ArgumentException($"IV must be {_blockSize} bytes");
        return iv;
    }

    public byte[] Encrypt(byte[] data)
    {
        _mode.Reset();
        var padded = (byte[])data.Clone();
        _padding.MakePadding(ref padded);
        return _mode.Encrypt(padded);
    }

    public byte[] Decrypt(byte[] data)
    {
        _mode.Reset();
        var dec = _mode.Decrypt(data);
        _padding.RemovePadding(ref dec);
        return dec;
    }


    private const int ChunkSize = 64 * 1024; //читаем по 64 КБ, последний кусок надо добить паддингом, а промежуточные — нет

    public Task EncryptFileAsync(string input, string output)
        => Task.Run(() => EncryptFile(input, output));

    public Task DecryptFileAsync(string input, string output)
        => Task.Run(() => DecryptFile(input, output));

    public void EncryptFile(string input, string output)
    {
        if (!File.Exists(input))
            throw new FileNotFoundException("Input file not found", input);

        using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read); //using — закроет и сбросит буферы при выходе
        using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None);

        _mode.Reset();

        if (inStream.Length == 0)
        {
            if (_padding is ZerosPadding)
                throw new InvalidOperationException(
                    "ZerosPadding не поддерживает пустой файл — используйте PKCS7/ANSIX923/ISO10126");
            var empty = Array.Empty<byte>();
            _padding.MakePadding(ref empty);
            var enc = _mode.Encrypt(empty);
            outStream.Write(enc, 0, enc.Length);
            return;
        }

        int chunkBytes = (ChunkSize / _blockSize) * _blockSize;
        var buffer = new byte[chunkBytes];
        byte[] carry = Array.Empty<byte>(); // хвост, не добитый до границы блока
        byte[] prev  = Array.Empty<byte>(); // предыдущий полный кусок
        bool first = true;

        while (true)
        {
            int got = inStream.Read(buffer, 0, chunkBytes);
            if (got == 0) break;

            var current = new byte[got];
            Array.Copy(buffer, current, got);

            // склеиваем carry с текущим куском
            if (carry.Length != 0)
            {
                var merged = new byte[carry.Length + current.Length]; //побайтовое копирование
                Buffer.BlockCopy(carry, 0, merged, 0, carry.Length);
                Buffer.BlockCopy(current, 0, merged, carry.Length, current.Length);
                current = merged;
                carry = Array.Empty<byte>();
            }

            // хвост, не кратный блоку, откладываем
            int tail = current.Length % _blockSize;
            if (tail != 0)
            {
                carry = new byte[tail];
                Buffer.BlockCopy(current, current.Length - tail, carry, 0, tail);
                Array.Resize(ref current, current.Length - tail);
            }

            if (!first && prev.Length != 0)
            {
                var enc = _mode.Encrypt(prev);
                outStream.Write(enc, 0, enc.Length);
            }

            first = false;
            prev = current;
        }

        if (prev.Length != 0 || carry.Length != 0)
        {
            var last = new byte[prev.Length + carry.Length];
            Buffer.BlockCopy(prev, 0, last, 0, prev.Length);
            Buffer.BlockCopy(carry, 0, last, prev.Length, carry.Length);

            _padding.MakePadding(ref last);
            var enc = _mode.Encrypt(last);
            outStream.Write(enc, 0, enc.Length);
        }
    }

    public void DecryptFile(string input, string output)
    {
        if (!File.Exists(input))
            throw new FileNotFoundException("Input file not found", input);

        using var inStream = new FileStream(input, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var outStream = new FileStream(output, FileMode.Create, FileAccess.Write, FileShare.None);

        _mode.Reset();

        if (inStream.Length == 0)
            throw new InvalidDataException("Зашифрованный файл пуст — повреждён или не шифровался");

        int chunkBytes = (ChunkSize / _blockSize) * _blockSize;
        var buffer = new byte[chunkBytes];
        byte[] carry = Array.Empty<byte>();

        while (true)
        {
            int got = inStream.Read(buffer, 0, chunkBytes);
            if (got == 0) break;

            var data = new byte[got];
            Array.Copy(buffer, data, got);

            if (carry.Length != 0)
            {
                var merged = new byte[carry.Length + data.Length];
                Buffer.BlockCopy(carry, 0, merged, 0, carry.Length);
                Buffer.BlockCopy(data, 0, merged, carry.Length, data.Length);
                data = merged;
                carry = Array.Empty<byte>();
            }

            int tail = data.Length % _blockSize;
            if (tail != 0)
            {
                carry = new byte[tail];
                Buffer.BlockCopy(data, data.Length - tail, carry, 0, tail);
                Array.Resize(ref data, data.Length - tail);
            }

            bool isLast = inStream.Position >= inStream.Length;

            if (isLast)
            {
                // последний кусок: добавляем хвост, расшифровываем с набивкой
                var last = new byte[data.Length + carry.Length];
                Buffer.BlockCopy(data, 0, last, 0, data.Length);
                Buffer.BlockCopy(carry, 0, last, data.Length, carry.Length);
                carry = Array.Empty<byte>();

                var dec = _mode.Decrypt(last);
                _padding.RemovePadding(ref dec);
                outStream.Write(dec, 0, dec.Length);
            }
            else if (data.Length != 0)
            {
                var dec = _mode.Decrypt(data);
                outStream.Write(dec, 0, dec.Length);
            }
        }
    }

    public void Dispose() {}
}
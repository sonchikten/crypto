using System.Numerics;

namespace Lab.Crypto;

//RC5-32/r/b
public sealed class RC5 : ISymmetricCipher
{
    private const uint P32 = 0xB7E15163; // Odd((e - 2) * 2^32)
    private const uint Q32 = 0x9E3779B9; // Odd((phi - 1) * 2^32)

    private readonly int _rounds;
    private uint[]? _s;

    public RC5(int rounds = 12)
    {
        if (rounds is < 0 or > 255)
            throw new ArgumentOutOfRangeException(nameof(rounds), "Число раундов RC5 должно быть в диапазоне 0..255.");
        _rounds = rounds;
    }

    public string Name => $"RC5-32/{_rounds}";
    public int BlockSize => 8;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length > 255)
            throw new ArgumentException("Длина ключа RC5 должна быть не более 255 байт.", nameof(key));

        int b = key.Length; //длина ключа в байтах 
        int c = Math.Max(1, (b + 3) / 4); //количество 32битных слов, необходимых для ключа 
        int t = 2 * (_rounds + 1);

        var l = new uint[c];
        for (int i = b - 1; i >= 0; i--)
            l[i / 4] = (l[i / 4] << 8) + key[i];

        var s = new uint[t];
        s[0] = P32;
        for (int i = 1; i < t; i++)
            s[i] = s[i - 1] + Q32;

        uint a = 0, bb = 0;
        int ii = 0, jj = 0;
        int n = 3 * Math.Max(t, c);
        for (int k = 0; k < n; k++)
        {
            a = s[ii] = BitOperations.RotateLeft(s[ii] + a + bb, 3);
            bb = l[jj] = BitOperations.RotateLeft(l[jj] + a + bb, (int)((a + bb) & 31));
            ii = (ii + 1) % t;
            jj = (jj + 1) % c;
        }
        _s = s;
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var s = RequireKey();
        CheckBlock(input, output);

        uint a = ReadLE(input, 0) + s[0];
        uint b = ReadLE(input, 4) + s[1];
        for (int i = 1; i <= _rounds; i++)
        {
            a = BitOperations.RotateLeft(a ^ b, (int)(b & 31)) + s[2 * i];
            b = BitOperations.RotateLeft(b ^ a, (int)(a & 31)) + s[2 * i + 1];
        }
        WriteLE(output, 0, a);
        WriteLE(output, 4, b);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        var s = RequireKey();
        CheckBlock(input, output);

        uint a = ReadLE(input, 0);
        uint b = ReadLE(input, 4);
        for (int i = _rounds; i >= 1; i--)
        {
            b = BitOperations.RotateRight(b - s[2 * i + 1], (int)(a & 31)) ^ a;
            a = BitOperations.RotateRight(a - s[2 * i], (int)(b & 31)) ^ b;
        }
        b -= s[1];
        a -= s[0];
        WriteLE(output, 0, a);
        WriteLE(output, 4, b);
    }

    private uint[] RequireKey() => _s ?? throw new InvalidOperationException("Ключ не установлен.");

    private static void CheckBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != 8 || output.Length != 8)
            throw new ArgumentException("Размер блока RC5-32 — 8 байт.");
    }

    private static uint ReadLE(ReadOnlySpan<byte> s, int o) =>
        (uint)(s[o] | (s[o + 1] << 8) | (s[o + 2] << 16) | (s[o + 3] << 24));

    private static void WriteLE(Span<byte> s, int o, uint v)
    {
        s[o] = (byte)v;
        s[o + 1] = (byte)(v >> 8);
        s[o + 2] = (byte)(v >> 16);
        s[o + 3] = (byte)(v >> 24);
    }
}

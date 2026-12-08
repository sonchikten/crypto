using System;

namespace Lab.Crypto;

public sealed class RC5 : ISymmetricCipher
{
    private readonly int _wordSize; //w биты
    private readonly int _rounds;
    private readonly int _wordBytes; // w/8 байт
    private readonly ulong _mask; //маска для обрезания числа до _wordSize бит
    private readonly ulong _p; //магические константы
    private readonly ulong _q;

    private ulong[]? _s;

    public RC5(int rounds = 12, int wordSize = 32)
    {
        if (rounds is < 0 or > 255)
            throw new ArgumentOutOfRangeException(
                nameof(rounds), "Число раундов RC5 должно быть в диапазоне 0..255.");

        if (wordSize is not (16 or 32 or 64))
            throw new ArgumentOutOfRangeException(
                nameof(wordSize), "Размер слова RC5 должен быть 16, 32 или 64 бита.");

        _rounds = rounds;
        _wordSize = wordSize;
        _wordBytes = wordSize / 8;

        _mask = wordSize == 64
            ? ulong.MaxValue //все 64 бита - единицы
            : (1UL << wordSize) - 1;

        (_p, _q) = wordSize switch
        {
            16 => (0xB7E1UL, 0x9E37UL),
            32 => (0xB7E15163UL, 0x9E3779B9UL),
            64 => (0xB7E151628AED2A6BUL, 0x9E3779B97F4A7C15UL),
            _ => throw new InvalidOperationException()
        };
    }

    public string Name => $"RC5-{_wordSize}/{_rounds}";

    public int BlockSize => 2 * _wordBytes;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);

        if (key.Length > 255)
            throw new ArgumentException("Длина ключа RC5 должна быть не более 255 байт.", nameof(key));

        int b = key.Length;
        int c = Math.Max(1, (b + _wordBytes - 1) / _wordBytes);
        int t = 2 * (_rounds + 1);
        var l = new ulong[c];

        for (int i = b - 1; i >= 0; i--)
        {
            int index = i / _wordBytes;
            l[index] = ((l[index] << 8) + key[i]) & _mask;
        }

        var s = new ulong[t];

        s[0] = _p;
        for (int i = 1; i < t; i++)
            s[i] = (s[i - 1] + _q) & _mask;

        ulong a = 0;
        ulong bb = 0;

        int ii = 0;
        int jj = 0;

        int n = 3 * Math.Max(t, c);

        for (int k = 0; k < n; k++)
        {
            a = s[ii] = RotateLeft(
                (s[ii] + a + bb) & _mask, 3);

            bb = l[jj] = RotateLeft(
                (l[jj] + a + bb) & _mask,
                (int)((a + bb) & (ulong)(_wordSize - 1)));

            ii = (ii + 1) % t;
            jj = (jj + 1) % c;
        }

        _s = s;
    }

    public void EncryptBlock(
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        var s = RequireKey();
        CheckBlock(input, output);

        int half = _wordBytes;

        ulong a = (ReadLE(input, 0) + s[0]) & _mask;
        ulong b = (ReadLE(input, half) + s[1]) & _mask;

        for (int i = 1; i <= _rounds; i++)
        {
            a = (RotateLeft(a ^ b, (int)(b & (ulong)(_wordSize - 1)))
                 + s[2 * i]) & _mask;

            b = (RotateLeft(b ^ a, (int)(a & (ulong)(_wordSize - 1)))
                 + s[2 * i + 1]) & _mask;
        }

        WriteLE(output, 0, a);
        WriteLE(output, half, b);
    }

    public void DecryptBlock(
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        var s = RequireKey();
        CheckBlock(input, output);

        int half = _wordBytes;

        ulong a = ReadLE(input, 0);
        ulong b = ReadLE(input, half);

        for (int i = _rounds; i >= 1; i--)
        {
            b = RotateRight(
                (b - s[2 * i + 1]) & _mask,
                (int)(a & (ulong)(_wordSize - 1))) ^ a;

            a = RotateRight(
                (a - s[2 * i]) & _mask,
                (int)(b & (ulong)(_wordSize - 1))) ^ b;

            a &= _mask;
            b &= _mask;
        }

        b = (b - s[1]) & _mask;
        a = (a - s[0]) & _mask;

        WriteLE(output, 0, a);
        WriteLE(output, half, b);
    }

    private ulong[] RequireKey()
    {
        return _s ?? throw new InvalidOperationException("Ключ не установлен.");
    }

    private void CheckBlock(
        ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (input.Length != BlockSize || output.Length != BlockSize)
            throw new ArgumentException(
                $"Размер блока RC5-{_wordSize} должен быть {BlockSize} байт.");
    }

    private ulong RotateLeft(ulong value, int count)
    {
        count %= _wordSize;

        if (count == 0)
            return value & _mask;

        return ((value << count) | (value >> (_wordSize - count)))
               & _mask;
    }

    private ulong RotateRight(ulong value, int count)
    {
        count %= _wordSize;

        if (count == 0)
            return value & _mask;

        return ((value >> count) | (value << (_wordSize - count)))
               & _mask;
    }

    private ulong ReadLE(ReadOnlySpan<byte> data, int offset) //чтение little-endian
    {
        ulong value = 0;

        for (int i = 0; i < _wordBytes; i++)
            value |= (ulong)data[offset + i] << (8 * i);

        return value;
    }

    private void WriteLE(Span<byte> data, int offset, ulong value)
    {
        for (int i = 0; i < _wordBytes; i++)
            data[offset + i] = (byte)(value >> (8 * i));
    }
}

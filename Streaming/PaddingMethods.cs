using System;
using Lab.Crypto;

namespace Lab.Streaming;

public class ZerosPadding : PaddingMethod
{
    public ZerosPadding(int size) { Block_Size = size; }

    public override void MakePadding(ref byte[] data)
    {
        int rem = data.Length % Block_Size;
        if (rem == 0) return;
        int pad = Block_Size - rem;
        Array.Resize(ref data, data.Length + pad);
    }

    public override void RemovePadding(ref byte[] data)
    {
        int end = data.Length;
        while (end > 0 && data[end - 1] == 0) end--;
        Array.Resize(ref data, end);
        if (data.Length == 0)
        {
            Array.Resize(ref data, 1);
            data[0] = 0;
        }
    }
}

public class ANSIX923Padding : PaddingMethod
{
    public ANSIX923Padding(int size) { Block_Size = size; }

    public override void MakePadding(ref byte[] data)
    {
        int paddingSize = Block_Size - data.Length % Block_Size;
        int start = data.Length;
        Array.Resize(ref data, data.Length + paddingSize);
        for (int i = start; i < data.Length; i++) data[i] = 0;
        data[data.Length - 1] = (byte)paddingSize;
    }

    public override void RemovePadding(ref byte[] data)
    {
        if (data.Length == 0) return;
        int paddingSize = data[data.Length - 1];
        if (paddingSize == 0) return;
        if (paddingSize > Block_Size)
            throw new InvalidOperationException("ANSIX923: invalid padding size");
        Array.Resize(ref data, data.Length - paddingSize);
    }
}

public class PKCS7Padding : PaddingMethod
{
    public PKCS7Padding(int size) { Block_Size = size; }

    public override void MakePadding(ref byte[] data)
    {
        int paddingSize = Block_Size - data.Length % Block_Size;
        int start = data.Length;
        Array.Resize(ref data, data.Length + paddingSize);
        for (int i = start; i < data.Length; i++) data[i] = (byte)paddingSize;
    }

    public override void RemovePadding(ref byte[] data)
    {
        if (data.Length == 0) return;
        int paddingSize = data[data.Length - 1];
        if (paddingSize == 0) return;
        if (paddingSize > Block_Size)
            throw new InvalidOperationException("PKCS7: invalid padding size");
        for (int i = data.Length - paddingSize; i < data.Length; i++)
            if (data[i] != (byte)paddingSize)
                throw new InvalidOperationException("PKCS7: invalid padding byte");
        Array.Resize(ref data, data.Length - paddingSize);
    }
}

public class ISO10126Padding : PaddingMethod
{
    private readonly Random _rng = new();

    public ISO10126Padding(int size) { Block_Size = size; }

    public override void MakePadding(ref byte[] data)
    {
        int paddingSize = Block_Size - data.Length % Block_Size;
        int start = data.Length;
        Array.Resize(ref data, data.Length + paddingSize);
        for (int i = start; i < data.Length - 1; i++)
            data[i] = (byte)_rng.Next(0, 256);
        data[data.Length - 1] = (byte)paddingSize;
    }

    public override void RemovePadding(ref byte[] data)
    {
        if (data.Length == 0) return;
        int paddingSize = data[data.Length - 1];
        if (paddingSize == 0) return;
        if (paddingSize > Block_Size)
            throw new InvalidOperationException("ISO10126: invalid padding size");
        Array.Resize(ref data, data.Length - paddingSize);
    }
}
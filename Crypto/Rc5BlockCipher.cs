using System;

namespace Lab.Crypto;

public sealed class Rc5BlockCipher : IBlockCipher
{
    private readonly RC5 _rc5;

    public Rc5BlockCipher(byte[] key, int rounds = 12, int wordSize = 32)
    {
        ArgumentNullException.ThrowIfNull(key);
        _rc5 = new RC5(rounds, wordSize);
        _rc5.SetKey(key);
    }

    public int BlockSize => _rc5.BlockSize;  

    public byte[] EncryptBlock(byte[] block)
    {
        var outp = new byte[BlockSize];
        _rc5.EncryptBlock(block, outp);
        return outp;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        var outp = new byte[BlockSize];
        _rc5.DecryptBlock(block, outp);
        return outp;
    }
}
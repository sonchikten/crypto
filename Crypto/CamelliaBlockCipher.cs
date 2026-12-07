namespace Lab.Crypto;

public sealed class CamelliaBlockCipher : IBlockCipher
{
    private readonly Camellia _camellia = new();

    public CamelliaBlockCipher(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        _camellia.SetKey(key);
    }

    public int BlockSize => _camellia.BlockSize; // 16

    public byte[] EncryptBlock(byte[] block)
    {
        var outp = new byte[BlockSize];
        _camellia.EncryptBlock(block, outp);
        return outp;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        var outp = new byte[BlockSize];
        _camellia.DecryptBlock(block, outp);
        return outp;
    }
}

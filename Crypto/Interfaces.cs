using Lab.Crypto;

namespace Lab.Crypto;

public enum CipherAlgorithm
{
    Camellia,
    RC5
}

public interface IBlockCipher
{
    int BlockSize { get; }                 // в байтах
    byte[] EncryptBlock(byte[] block);     // длина = BlockSize
    byte[] DecryptBlock(byte[] block);     // длина = BlockSize
}

public enum EncryptionMode
{
    ECB,
    CBC,
    PCBC,
    CFB,
    OFB,
    CTR,
    RandomDelta
}

public enum PaddingMode
{
    Zeros,
    ANSIX923,
    PKCS7,
    ISO10126
}

public abstract class EncryptionMethod
{
    protected IBlockCipher Cipher = null!;
    protected int BlockSize => Cipher.BlockSize;

    public abstract byte[] Encrypt(byte[] data);
    public abstract byte[] Decrypt(byte[] data);
    public abstract void Reset();
}

public abstract class PaddingMethod
{
    protected int Block_Size;
    public abstract void MakePadding(ref byte[] data);
    public abstract void RemovePadding(ref byte[] data);
}
namespace Lab.Crypto;

public interface ISymmetricCipher
{
    string Name { get; }
    
    int BlockSize { get; } // в байтах 
    void SetKey(byte[] key);
    void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
    void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output);
}
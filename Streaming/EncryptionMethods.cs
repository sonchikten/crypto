using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading.Tasks;
using Lab.Crypto;

namespace Lab.Streaming;

public class ECBMode : EncryptionMethod
{
    public ECBMode(IBlockCipher cipher) { Cipher = cipher; }

    public override byte[] Encrypt(byte[] data) => Process(data, encrypt: true);
    public override byte[] Decrypt(byte[] data) => Process(data, encrypt: false);
    public override void Reset() { }

    private byte[] Process(byte[] data, bool encrypt)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("ECB: bad data size");

        int numBlocks = data.Length / bs;
        if (numBlocks == 0) return Array.Empty<byte>();

        var output = new byte[data.Length];

        int numThreads = Math.Min(Environment.ProcessorCount, numBlocks);
        int blocksPerThread = numBlocks / numThreads;
        int extraBlocks = numBlocks % numThreads;

        var tasks = new List<Task>();
        int startBlock = 0;
        for (int t = 0; t < numThreads; t++)
        {
            int endBlock = startBlock + blocksPerThread + (t < extraBlocks ? 1 : 0);
            int s = startBlock, e = endBlock;
            tasks.Add(Task.Run(() =>
            {
                for (int blockIdx = s; blockIdx < e; blockIdx++)
                {
                    int i = blockIdx * bs;
                    var block = new byte[bs];
                    Array.Copy(data, i, block, 0, bs);
                    var result = encrypt ? Cipher.EncryptBlock(block) : Cipher.DecryptBlock(block);
                    Array.Copy(result, 0, output, i, bs);
                }
            }));
            startBlock = endBlock;
        }
        Task.WaitAll(tasks.ToArray());
        return output;
    }
}

/*
c_i = E(m_i XOR c_{i-1})
m_i = D(c_i) XOR c_{i-1}
*/

public class CBCMode : EncryptionMethod
{
    private byte[] _iv;
    private byte[] _feedback;

    public CBCMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _feedback = (byte[])iv.Clone();
    }

    public override void Reset() { _feedback = (byte[])_iv.Clone(); }

    public override byte[] Encrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("CBC: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("CBC: bad IV size");

        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += bs)
        {
            var x = new byte[bs];
            for (int j = 0; j < bs; j++) x[j] = (byte)(data[i + j] ^ _feedback[j]);
            var enc = Cipher.EncryptBlock(x);
            Array.Copy(enc, 0, output, i, bs);
            _feedback = enc;
        }
        return output;
    }

    public override byte[] Decrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("CBC: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("CBC: bad IV size");

        int numBlocks = data.Length / bs;
        if (numBlocks == 0) return Array.Empty<byte>();

        var output = new byte[data.Length];
        var prevFirst = (byte[])_feedback.Clone();

        int numThreads = Math.Min(Environment.ProcessorCount, numBlocks);
        int blocksPerThread = numBlocks / numThreads;
        int extraBlocks = numBlocks % numThreads;

        var tasks = new List<Task>();
        int startBlock = 0;
        for (int t = 0; t < numThreads; t++)
        {
            int endBlock = startBlock + blocksPerThread + (t < extraBlocks ? 1 : 0);
            int s = startBlock, e = endBlock;
            tasks.Add(Task.Run(() =>
            {
                for (int i = s; i < e; i++)
                {
                    var block = new byte[bs];
                    Array.Copy(data, i * bs, block, 0, bs);
                    var dec = Cipher.DecryptBlock(block);
                    byte[] prev;
                    if (i == 0) prev = prevFirst;
                    else { prev = new byte[bs]; Array.Copy(data, (i - 1) * bs, prev, 0, bs); }
                    for (int j = 0; j < bs; j++) output[i * bs + j] = (byte)(dec[j] ^ prev[j]);
                }
            }));
            startBlock = endBlock;
        }
        Task.WaitAll(tasks.ToArray());

        // feedback_ = последний блок шифртекста
        _feedback = new byte[bs];
        Array.Copy(data, data.Length - bs, _feedback, 0, bs);
        return output;
    }
}

/*
c_i = E(m_i XOR m_{i-1} XOR c_{i-1})     
*/
public class PCBCMode : EncryptionMethod
{
    private byte[] _iv;
    private byte[] _feedback;

    public PCBCMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _feedback = (byte[])iv.Clone();
    }

    public override void Reset() { _feedback = (byte[])_iv.Clone(); }

    public override byte[] Encrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("PCBC: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("PCBC: bad IV size");

        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += bs)
        {
            var x = new byte[bs];
            for (int j = 0; j < bs; j++) x[j] = (byte)(data[i + j] ^ _feedback[j]);
            var enc = Cipher.EncryptBlock(x);
            Array.Copy(enc, 0, output, i, bs);
            for (int j = 0; j < bs; j++) _feedback[j] = (byte)(data[i + j] ^ enc[j]);
        }
        return output;
    }

    public override byte[] Decrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("PCBC: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("PCBC: bad IV size");

        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += bs)
        {
            var block = new byte[bs];
            Array.Copy(data, i, block, 0, bs);
            var dec = Cipher.DecryptBlock(block);
            var x = new byte[bs];
            for (int j = 0; j < bs; j++) x[j] = (byte)(dec[j] ^ _feedback[j]);
            Array.Copy(x, 0, output, i, bs);
            for (int j = 0; j < bs; j++) _feedback[j] = (byte)(x[j] ^ block[j]);
        }
        return output;
    }
}

/*
c_i = m_i XOR E(c_{i-1})      
m_i = c_i XOR E(c_{i-1})
*/

public class CFBMode : EncryptionMethod
{
    private byte[] _iv;
    private byte[] _feedback;

    public CFBMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _feedback = (byte[])iv.Clone();
    }

    public override void Reset() { _feedback = (byte[])_iv.Clone(); }

    public override byte[] Encrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("CFB: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("CFB: bad IV size");

        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += bs)
        {
            var enc = Cipher.EncryptBlock(_feedback);
            var x = new byte[bs];
            for (int j = 0; j < bs; j++) x[j] = (byte)(data[i + j] ^ enc[j]);
            Array.Copy(x, 0, output, i, bs);
            _feedback = x;
        }
        return output;
    }

    public override byte[] Decrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("CFB: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("CFB: bad IV size");

        int numBlocks = data.Length / bs;
        if (numBlocks == 0) return Array.Empty<byte>();

        var output = new byte[data.Length];
        var prevFirst = (byte[])_feedback.Clone();

        int numThreads = Math.Min(Environment.ProcessorCount, numBlocks);
        int blocksPerThread = numBlocks / numThreads;
        int extraBlocks = numBlocks % numThreads;

        var tasks = new List<Task>();
        int startBlock = 0;
        for (int t = 0; t < numThreads; t++)
        {
            int endBlock = startBlock + blocksPerThread + (t < extraBlocks ? 1 : 0);
            int s = startBlock, e = endBlock;
            tasks.Add(Task.Run(() =>
            {
                for (int blockIdx = s; blockIdx < e; blockIdx++)
                {
                    int i = blockIdx * bs;
                    byte[] feedback;
                    if (blockIdx == 0) feedback = prevFirst;
                    else { feedback = new byte[bs]; Array.Copy(data, (blockIdx - 1) * bs, feedback, 0, bs); }
                    var enc = Cipher.EncryptBlock(feedback);
                    for (int j = 0; j < bs; j++) output[i + j] = (byte)(data[i + j] ^ enc[j]);
                }
            }));
            startBlock = endBlock;
        }
        Task.WaitAll(tasks.ToArray());

        _feedback = new byte[bs];
        Array.Copy(data, data.Length - bs, _feedback, 0, bs);
        return output;
    }
}

/*
g_0 = IV
g_i = E(g_{i-1})  
c_i = m_i XOR g_i
m_i = c_i XOR g_i
*/
public class OFBMode : EncryptionMethod
{
    private byte[] _iv;
    private byte[] _feedback;

    public OFBMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _feedback = (byte[])iv.Clone();
    }

    public override void Reset() { _feedback = (byte[])_iv.Clone(); }

    public override byte[] Encrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("OFB: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("OFB: bad IV size");

        var output = new byte[data.Length];
        for (int i = 0; i < data.Length; i += bs)
        {
            _feedback = Cipher.EncryptBlock(_feedback);
            for (int j = 0; j < bs; j++) output[i + j] = (byte)(data[i + j] ^ _feedback[j]);
        }
        return output;
    }

    public override byte[] Decrypt(byte[] data) => Encrypt(data);
}

/*
c_i = m_i XOR E(IV + i)   
m_i = c_i XOR E(IV + i)
*/

public class CTRMode : EncryptionMethod
{
    private byte[] _iv;
    private ulong _counter;

    public CTRMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _counter = 0;
    }

    public override void Reset() { _counter = 0; }

    public override byte[] Encrypt(byte[] data)
    {
        if (data.Length == 0) return data;
        int bs = BlockSize;
        if (bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("CTR: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("CTR: bad IV size");

        var result = (byte[])data.Clone();
        int numBlocks = data.Length / bs;
        if (numBlocks == 0) return result;

        int numThreads = Math.Min(Environment.ProcessorCount, numBlocks);
        int blocksPerThread = numBlocks / numThreads;
        int extraBlocks = numBlocks % numThreads;
        ulong baseCounter = _counter;

        var tasks = new List<Task>();
        int startBlock = 0;
        for (int t = 0; t < numThreads; t++)
        {
            int endBlock = startBlock + blocksPerThread + (t < extraBlocks ? 1 : 0);
            int s = startBlock, e = endBlock;
            tasks.Add(Task.Run(() =>
            {
                for (int blockIdx = s; blockIdx < e; blockIdx++)
                {
                    int i = blockIdx * bs;
                    ulong counter = baseCounter + (ulong)blockIdx;
                    var counterValue = AddNumberToBytes(_iv, counter);
                    var enc = Cipher.EncryptBlock(counterValue);
                    for (int j = 0; j < bs; j++) result[i + j] ^= enc[j];
                }
            }));
            startBlock = endBlock;
        }
        Task.WaitAll(tasks.ToArray());

        _counter += (ulong)numBlocks;
        return result;
    }

    public override byte[] Decrypt(byte[] data) => Encrypt(data);

    private static byte[] AddNumberToBytes(byte[] iv, ulong number)
    {
        var result = (byte[])iv.Clone();
        // прибавляем number к последним 8 байтам (big-endian)
        int len = result.Length;
        ulong carry = number;
        for (int i = len - 1; i >= 0 && carry > 0; i--)
        {
            ulong sum = result[i] + (carry & 0xFF);
            result[i] = (byte)(sum & 0xFF);
            carry = (carry >> 8) + (sum >> 8);
        }
        return result;
    }
}

/*
s_0 = IV
s_i = s_{i-1} + delta       
c_i = m_i XOR E(s_i)
m_i = c_i XOR E(s_i)
*/

public class RandomDeltaMode : EncryptionMethod
{
    private byte[] _iv;
    private byte[] _delta;
    private byte[] _state;

    public RandomDeltaMode(IBlockCipher cipher, byte[] iv)
    {
        Cipher = cipher;
        _iv = (byte[])iv.Clone();
        _state = (byte[])iv.Clone();

        int bs = BlockSize;
        _delta = new byte[bs];
        for (int i = bs / 2; i < bs; i++) _delta[i] = _iv[i];
    }

    public override void Reset() { _state = (byte[])_iv.Clone(); }

    public override byte[] Encrypt(byte[] data)
    {
        int bs = BlockSize;
        if (data.Length == 0 || bs == 0 || data.Length % bs != 0)
            throw new ArgumentException("RandomDelta: bad data size");
        if (_iv.Length != bs)
            throw new ArgumentException("RandomDelta: bad IV size");

        int numBlocks = data.Length / bs;
        var output = new byte[data.Length];

        int numThreads = Math.Min(Environment.ProcessorCount, numBlocks);
        int blocksPerThread = numBlocks / numThreads;
        int extraBlocks = numBlocks % numThreads;

        var stateStart = (byte[])_state.Clone();
        var deltaCopy = (byte[])_delta.Clone();

        var tasks = new List<Task>();
        int startBlock = 0;
        for (int t = 0; t < numThreads; t++)
        {
            int endBlock = startBlock + blocksPerThread + (t < extraBlocks ? 1 : 0);
            int s = startBlock, e = endBlock;
            tasks.Add(Task.Run(() =>
            {
                var state = (byte[])stateStart.Clone();
                // прибавление delta startBlock раз
                for (int k = 0; k < s; k++) AddDeltaInPlace(state, deltaCopy);

                for (int blockIdx = s; blockIdx < e; blockIdx++)
                {
                    int i = blockIdx * bs;
                    var enc = Cipher.EncryptBlock(state);
                    for (int j = 0; j < bs; j++) output[i + j] = (byte)(data[i + j] ^ enc[j]);
                    AddDeltaInPlace(state, deltaCopy);
                }
            }));
            startBlock = endBlock;
        }
        Task.WaitAll(tasks.ToArray());

        // обновляем _state на numBlocks прибавлений
        for (int k = 0; k < numBlocks; k++) AddDeltaInPlace(_state, _delta);

        return output;
    }

    public override byte[] Decrypt(byte[] data) => Encrypt(data);

    private static void AddDeltaInPlace(byte[] state, byte[] delta)
    {
        bool carry = false;
        for (int j = state.Length; j > 0; j--)
        {
            int sum = state[j - 1] + delta[j - 1] + (carry ? 1 : 0);
            state[j - 1] = (byte)(sum & 0xFF);
            carry = sum > 0xFF;
        }
    }
}
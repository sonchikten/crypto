using System;
using System.Buffers.Binary;
using System.Linq;
using System.Numerics;
using Lab.Crypto; // Твой namespace

namespace Lab.Crypto;

public sealed class Camellia : ISymmetricCipher
{
    private static readonly byte[] S1 =
    {
        112,130, 44,236,179, 39,192,229,228,133, 87, 53,234, 12,174, 65,
         35,239,107,147, 69, 25,165, 33,237, 14, 79, 78, 29,101,146,189,
        134,184,175,143,124,235, 31,206, 62, 48,220, 95, 94,197, 11, 26,
        166,225, 57,202,213, 71, 93, 61,217, 1, 90,214, 81, 86,108, 77,
        139, 13,154,102,251,204,176, 45,116, 18, 43, 32,240,177,132,153,
        223, 76,203,194, 52,126,118, 5,109,183,169, 49,209, 23, 4,215,
         20, 88, 58, 97,222, 27, 17, 28, 50, 15,156, 22, 83, 24,242, 34,
        254, 68,207,178,195,181,122,145, 36, 8,232,168, 96,252,105, 80,
        170,208,160,125,161,137, 98,151, 84, 91, 30,149,224,255,100,210,
         16,196, 0, 72,163,247,117,219,138, 3,230,218, 9, 63,221,148,
        135, 92,131, 2,205, 74,144, 51,115,103,246,243,157,127,191,226,
         82,155,216, 38,200, 55,198, 59,129,150,111, 75, 19,190, 99, 46,
        233,121,167,140,159,110,188,142, 41,245,249,182, 47,253,180, 89,
        120,152, 6,106,231, 70,113,186,212, 37,171, 66,136,162,141,250,
        114, 7,185, 85,248,238,172, 10, 54, 73, 42,104, 60, 56,241,164,
         64, 40,211,123,187,201, 67,193, 21,227,173,244,119,199,128,158
    };

    private static readonly byte[] S2 = new byte[256];  
    private static readonly byte[] S3 = new byte[256];  
    private static readonly byte[] S4 = new byte[256]; 

    private static readonly ulong[] Sigma =
    {
        0xA09E667F3BCC908B, 0xB67AE8584CAA73B2, 0xC6EF372FE94F82BE,
        0x54FF53A5F1D36F1C, 0x10E527FADE682D1D, 0xB05688C2B3E6C1FD
    };

    static Camellia()
    {
        for (int x = 0; x < 256; x++)
        {
            byte v = S1[x];
            S2[x] = (byte)((v << 1) | (v >> 7));
            S3[x] = (byte)((v >> 1) | (v << 7));
            S4[x] = S1[(byte)((x << 1) | (x >> 7))];
        }
    }

    private ulong[]? _kw, _k, _ke, _dkw, _dk, _dke;

    public string Name => "Camellia";
    public int BlockSize => 16;

    public void SetKey(byte[] key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("Ключ Camellia: 16, 24 или 32 байта (128/192/256 бит).", nameof(key));

        ulong klH = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(0, 8));
        ulong klL = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8, 8));
        ulong krH = 0, krL = 0;
        if (key.Length == 24)
        {
            krH = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            krL = ~krH;
        }
        else if (key.Length == 32)
        {
            krH = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            krL = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(24, 8));
        }

        ulong d1 = klH ^ krH, d2 = klL ^ krL;
        d2 ^= F(d1, Sigma[0]);
        d1 ^= F(d2, Sigma[1]);
        d1 ^= klH; d2 ^= klL;
        d2 ^= F(d1, Sigma[2]);
        d1 ^= F(d2, Sigma[3]);
        (ulong H, ulong L) ka = (d1, d2);

        d1 ^= krH; d2 ^= krL;
        d2 ^= F(d1, Sigma[4]);
        d1 ^= F(d2, Sigma[5]);
        (ulong H, ulong L) kb = (d1, d2);

        (ulong H, ulong L) kl = (klH, klL), kr = (krH, krL);

        var kw = new ulong[4]; //4 ключа отбеливания
        ulong[] k; //массив раундовых ключей
        ulong[] ke; //массив клбчей для FL/FL^-1

        if (key.Length == 16)
        {
            k = new ulong[18];
            ke = new ulong[4];
            kw[0] = kl.H; kw[1] = kl.L;

            (k[0], k[1])   = Rot(ka, 0);      
            (k[2], k[3])   = Rot(kl, 15);    
            (k[4], k[5])   = Rot(ka, 15);    
            (ke[0], ke[1]) = Rot(ka, 30);    
            (k[6], k[7])   = Rot(kl, 45);    
            k[8]  = Rot(ka, 45).H;           
            k[9]  = Rot(kl, 60).L;            
            (k[10], k[11]) = Rot(ka, 60);     
            (ke[2], ke[3]) = Rot(kl, 77);     
            (k[12], k[13]) = Rot(kl, 94);     
            (k[14], k[15]) = Rot(ka, 94);     
            (k[16], k[17]) = Rot(kl, 111);    
            (kw[2], kw[3]) = Rot(ka, 111);   
        }
        else
        {
            k = new ulong[24];
            ke = new ulong[6];
            kw[0] = kl.H; kw[1] = kl.L;

            (k[0], k[1]) = Rot(kb, 0);
            (k[2], k[3]) = Rot(kr, 15);
            (k[4], k[5]) = Rot(ka, 15);
            (ke[0], ke[1]) = Rot(kr, 30);
            (k[6], k[7]) = Rot(kb, 30);
            (k[8], k[9]) = Rot(kl, 45);
            (k[10], k[11]) = Rot(ka, 45);
            
            (ke[2], ke[3]) = Rot(kl, 60);
            
            (k[12], k[13]) = Rot(kr, 60);
            (k[14], k[15]) = Rot(kb, 60);
            (k[16], k[17]) = Rot(kl, 77);
            
            (ke[4], ke[5]) = Rot(ka, 77);
            
            (k[18], k[19]) = Rot(kr, 94);
            (k[20], k[21]) = Rot(ka, 94);
            (k[22], k[23]) = Rot(kl, 111);
            
            kw[2] = Rot(kb, 111).H;
            kw[3] = Rot(kb, 111).L;
        }

        _kw = kw; _k = k; _ke = ke;

        //все ключи для дешифрования
        _dkw = new[] { kw[2], kw[3], kw[0], kw[1] };
        _dk = Enumerable.Reverse(k).ToArray();
        _dke = Enumerable.Reverse(ke).ToArray();
    }

    public void EncryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (_kw is null) throw new InvalidOperationException("Ключ не установлен (вызовите SetKey).");
        Process(input, output, _kw, _k!, _ke!, encrypt: true);
    }

    public void DecryptBlock(ReadOnlySpan<byte> input, Span<byte> output)
    {
        if (_dkw is null) throw new InvalidOperationException("Ключ не установлен (вызовите SetKey).");
        Process(input, output, _dkw, _dk!, _dke!, encrypt: false);
    }

    private static void Process(ReadOnlySpan<byte> input, Span<byte> output, ulong[] kw, ulong[] k, ulong[] ke, bool encrypt)
    {
        if (input.Length != 16 || output.Length != 16)
            throw new ArgumentException("Размер блока Camellia — 16 байт.");

        ulong d1 = BinaryPrimitives.ReadUInt64BigEndian(input[..8]) ^ kw[0];
        ulong d2 = BinaryPrimitives.ReadUInt64BigEndian(input[8..]) ^ kw[1];

        int rounds = k.Length; //количество раундовых ключей 
        for (int r = 0; r < rounds; r += 2)
        {
            d2 ^= F(d1, k[r]);
            d1 ^= F(d2, k[r + 1]);

            // после 6-го, 12-го (и 18-го) раунда — слой FL / FL^-1.
            if ((r + 2) % 6 == 0 && r + 2 < rounds)
            {
                if (encrypt)
                {
                    int i = (r + 2) / 6 * 2 - 2;
                    d1 = FL(d1, ke[i]);
                    d2 = FLInv(d2, ke[i + 1]);
                }
                else
                {
                    int numLayers = rounds / 6; 
                    int layerIdx = (r + 2) / 6; 
                    int i = (numLayers - layerIdx) * 2;
                    d1 = FLInv(d1, ke[i]);
                    d2 = FL(d2, ke[i + 1]);
                }
            }
        }

        d2 ^= kw[2];
        d1 ^= kw[3];
        BinaryPrimitives.WriteUInt64BigEndian(output[..8], d2);
        BinaryPrimitives.WriteUInt64BigEndian(output[8..], d1);
    }

    private static ulong F(ulong x, ulong k)
    {
        x ^= k;
        byte t1 = S1[(byte)(x >> 56)];
        byte t2 = S2[(byte)(x >> 48)];
        byte t3 = S3[(byte)(x >> 40)];
        byte t4 = S4[(byte)(x >> 32)];
        byte t5 = S2[(byte)(x >> 24)];
        byte t6 = S3[(byte)(x >> 16)];
        byte t7 = S4[(byte)(x >> 8)];
        byte t8 = S1[(byte)x];

        byte y1 = (byte)(t1 ^ t3 ^ t4 ^ t6 ^ t7 ^ t8);
        byte y2 = (byte)(t1 ^ t2 ^ t4 ^ t5 ^ t7 ^ t8);
        byte y3 = (byte)(t1 ^ t2 ^ t3 ^ t5 ^ t6 ^ t8);
        byte y4 = (byte)(t2 ^ t3 ^ t4 ^ t5 ^ t6 ^ t7);
        byte y5 = (byte)(t1 ^ t2 ^ t6 ^ t7 ^ t8);
        byte y6 = (byte)(t2 ^ t3 ^ t5 ^ t7 ^ t8);
        byte y7 = (byte)(t3 ^ t4 ^ t5 ^ t6 ^ t8);
        byte y8 = (byte)(t1 ^ t4 ^ t5 ^ t6 ^ t7);

        return ((ulong)y1 << 56) | ((ulong)y2 << 48) | ((ulong)y3 << 40) | ((ulong)y4 << 32) |
               ((ulong)y5 << 24) | ((ulong)y6 << 16) | ((ulong)y7 << 8) | y8;
    }

    private static ulong FL(ulong x, ulong ke)
    {
        uint xl = (uint)(x >> 32), xr = (uint)x;
        uint kl = (uint)(ke >> 32), kr = (uint)ke;
        xr ^= BitOperations.RotateLeft(xl & kl, 1);
        xl ^= xr | kr;
        return ((ulong)xl << 32) | xr;
    }

    private static ulong FLInv(ulong y, ulong ke)
    {
        uint yl = (uint)(y >> 32), yr = (uint)y;
        uint kl = (uint)(ke >> 32), kr = (uint)ke;
        yl ^= yr | kr;
        yr ^= BitOperations.RotateLeft(yl & kl, 1);
        return ((ulong)yl << 32) | yr;
    }

    private static (ulong H, ulong L) Rot((ulong H, ulong L) v, int n)
    {
        ulong h = v.H, l = v.L;
        n &= 127;
        if (n >= 64) { (h, l) = (l, h); n -= 64; }
        if (n == 0) return (h, l);
        return ((h << n) | (l >> (64 - n)), (l << n) | (h >> (64 - n)));
    }
}
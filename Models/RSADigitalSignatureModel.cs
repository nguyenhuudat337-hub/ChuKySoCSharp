using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace RSACKS_CSharp.Models;

/// <summary>
/// RSADigitalSignatureModel.cs
/// Chịu trách nhiệm về các phép toán toán học và mật mã liên quan đến
/// sinh khóa RSA, ký văn bản và kiểm tra chữ ký số.
/// </summary>
public class RSADigitalSignatureModel
{
    // ============================================================
    //  THUỘC TÍNH
    // ============================================================

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? P { get; set; }       // Số nguyên tố lớn thứ nhất

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? Q { get; set; }       // Số nguyên tố lớn thứ hai

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? N { get; set; }       // Modulus: n = p * q

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? Phi { get; set; }     // Hàm Euler: phi(n) = (p-1)*(q-1)

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? E { get; set; }       // Khóa công khai (public exponent)

    [JsonConverter(typeof(BigIntegerJsonConverter))]
    public BigInteger? D { get; set; }       // Khóa bí mật (private exponent)

    // ============================================================
    //  BƯỚC 1: SINH KHÓA TỰ ĐỘNG
    // ============================================================

    /// <summary>
    /// Sinh khóa RSA tự động với độ dài bit cho trước.
    /// </summary>
    /// <param name="bitLength">Độ dài bit của modulus n (khuyến nghị >= 512 để demo, 2048 thực tế)</param>
    public void GenerateKeyAuto(int bitLength)
    {
        int halfBit = bitLength / 2;

        // Sinh hai số nguyên tố ngẫu nhiên p, q
        P = GenerateRandomPrime(halfBit);
        Q = GenerateRandomPrime(halfBit);

        // Đảm bảo p != q
        while (P == Q)
        {
            Q = GenerateRandomPrime(halfBit);
        }

        ComputeKeys();
    }

    // ============================================================
    //  BƯỚC 1: SINH KHÓA TỰ CHỌN (nhập p, q thủ công)
    // ============================================================

    /// <summary>
    /// Sinh khóa RSA từ hai số nguyên tố p, q do người dùng nhập.
    /// </summary>
    public void GenerateKeyManual(string pStr, string qStr)
    {
        BigInteger pInput = BigInteger.Parse(pStr.Trim());
        BigInteger qInput = BigInteger.Parse(qStr.Trim());

        if (!IsPrime(pInput)) throw new ArgumentException("p không phải số nguyên tố!");
        if (!IsPrime(qInput)) throw new ArgumentException("q không phải số nguyên tố!");
        if (pInput == qInput)  throw new ArgumentException("p và q phải khác nhau!");

        P = pInput;
        Q = qInput;
        ComputeKeys();
    }

    /// <summary>
    /// Tính n, phi(n), e, d sau khi đã có p và q.
    /// </summary>
    private void ComputeKeys()
    {
        // n = p * q
        N = P!.Value * Q!.Value;

        // phi(n) = (p-1)*(q-1)
        Phi = (P.Value - 1) * (Q.Value - 1);

        // Chọn e: thường dùng 65537, nếu không hợp lệ thì tìm e khác
        E = 65537;
        if (E >= Phi || BigInteger.GreatestCommonDivisor(E.Value, Phi.Value) != 1)
        {
            E = 3;
            while (BigInteger.GreatestCommonDivisor(E.Value, Phi.Value) != 1)
            {
                E += 2;
            }
        }

        // d = e^(-1) mod phi(n) — dùng Thuật toán Euclid Mở rộng
        D = ModInverse(E.Value, Phi.Value);
    }

    // ============================================================
    //  BƯỚC 2: KÝ VĂN BẢN
    // ============================================================

    /// <summary>
    /// Tạo chữ ký số RSA cho văn bản.
    /// Chữ ký S = H(M)^d mod n
    /// </summary>
    /// <param name="message">Nội dung văn bản cần ký</param>
    /// <returns>Chữ ký dạng chuỗi hex</returns>
    public string Sign(string message)
    {
        if (D == null || N == null) throw new InvalidOperationException("Chưa sinh khóa!");

        // Băm thông điệp bằng SHA-256
        BigInteger hashValue = HashMessage(message);

        // S = H(M)^d mod n
        BigInteger signature = BigInteger.ModPow(hashValue, D.Value, N.Value);

        string hex = signature.ToString("X");
        // BigInteger.ToString("X") thường thêm số '0' ở đầu nếu bit cao nhất của byte đầu tiên là 1
        // để đảm bảo số đó được hiểu là số dương. Với chữ ký RSA, ta nên loại bỏ nó để hiển thị đẹp hơn.
        if (hex.StartsWith("0") && hex.Length > 1)
        {
            hex = hex.Substring(1);
        }
        return hex;
    }

    // ============================================================
    //  BƯỚC 3: XÁC MINH CHỮ KÝ
    // ============================================================

    /// <summary>
    /// Xác minh chữ ký RSA.
    /// Kiểm tra: S^e mod n == H(M)
    /// </summary>
    /// <param name="message">Nội dung văn bản gốc</param>
    /// <param name="signatureHex">Chữ ký dạng hex</param>
    /// <returns>Kết quả: "Hợp lệ", "Văn bản đã bị thay đổi", hoặc "Chữ ký đã bị thay đổi"</returns>
    public string Verify(string message, string signatureHex)
    {
        if (E == null || N == null) throw new InvalidOperationException("Chưa có khóa công khai!");

        // Băm thông điệp nhận được
        BigInteger hashOfMessage = HashMessage(message);

        // Giải mã chữ ký: H' = S^e mod n
        BigInteger sigValue;
        try
        {
            sigValue = BigInteger.Parse("0" + signatureHex.Trim(), System.Globalization.NumberStyles.HexNumber);
        }
        catch (FormatException)
        {
            return "Chữ ký đã bị thay đổi";
        }

        // Kiểm tra chữ ký nằm trong khoảng hợp lệ [0, n)
        if (sigValue >= N.Value || sigValue.Sign < 0)
        {
            return "Chữ ký đã bị thay đổi";
        }

        BigInteger recovered = BigInteger.ModPow(sigValue, E.Value, N.Value);

        if (recovered == hashOfMessage)
        {
            return "Hợp lệ";
        }
        else
        {
            // Phân biệt: văn bản bị đổi vs chữ ký bị đổi
            try
            {
                BigInteger testMsg = BigInteger.ModPow(sigValue, E.Value, N.Value);
                if (testMsg.GetBitLength() <= N.Value.GetBitLength())
                {
                    return "Văn bản đã bị thay đổi";
                }
            }
            catch { }
            return "Chữ ký đã bị thay đổi";
        }
    }

    // ============================================================
    //  HÀM HỖ TRỢ
    // ============================================================

    /// <summary>
    /// Hàm băm SHA-256 và chuyển thành BigInteger.
    /// </summary>
    private BigInteger HashMessage(string message)
    {
        byte[] hashBytes = SHA256.HashData(Encoding.UTF8.GetBytes(message));

        // Thêm byte 0 ở cuối mảng (BigInteger little-endian) để đảm bảo số dương
        byte[] positiveHash = new byte[hashBytes.Length + 1];
        // BigInteger trong C# dùng little-endian, cần reverse
        Array.Reverse(hashBytes);
        Array.Copy(hashBytes, positiveHash, hashBytes.Length);
        positiveHash[hashBytes.Length] = 0; // đảm bảo dương

        BigInteger hash = new BigInteger(positiveHash);
        // Đưa về mod n để đảm bảo hash < n
        return BigInteger.Remainder(hash, N!.Value);
    }

    /// <summary>
    /// Kiểm tra số nguyên tố bằng Miller-Rabin (xác suất cao).
    /// </summary>
    public static bool IsPrime(BigInteger n)
    {
        if (n < 2) return false;
        if (n == 2 || n == 3) return true;
        if (n % 2 == 0) return false;

        // Miller-Rabin primality test với 20 vòng
        BigInteger d = n - 1;
        int r = 0;
        while (d % 2 == 0)
        {
            d /= 2;
            r++;
        }

        // Số vòng test
        int[] witnesses = { 2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37 };

        foreach (int a in witnesses)
        {
            if (a >= n) continue;

            BigInteger x = BigInteger.ModPow(a, d, n);
            if (x == 1 || x == n - 1) continue;

            bool found = false;
            for (int i = 0; i < r - 1; i++)
            {
                x = BigInteger.ModPow(x, 2, n);
                if (x == n - 1)
                {
                    found = true;
                    break;
                }
            }

            if (!found) return false;
        }

        return true;
    }

    /// <summary>
    /// Sinh số nguyên tố ngẫu nhiên với độ dài bit cho trước.
    /// </summary>
    private static BigInteger GenerateRandomPrime(int bitLength)
    {
        while (true)
        {
            BigInteger candidate = GenerateRandomBigInteger(bitLength);
            // Đảm bảo số lẻ
            candidate |= 1;
            // Đảm bảo bit cao nhất được set
            candidate |= BigInteger.One << (bitLength - 1);

            if (IsPrime(candidate))
                return candidate;
        }
    }

    /// <summary>
    /// Sinh số BigInteger ngẫu nhiên với độ dài bit cho trước.
    /// </summary>
    private static BigInteger GenerateRandomBigInteger(int bitLength)
    {
        int byteLength = (bitLength + 7) / 8;
        byte[] bytes = new byte[byteLength + 1]; // +1 byte cho sign
        RandomNumberGenerator.Fill(bytes.AsSpan(0, byteLength));
        bytes[byteLength] = 0; // đảm bảo dương

        // Mask bit thừa ở byte cuối cùng (trước sign byte)
        int excessBits = byteLength * 8 - bitLength;
        if (excessBits > 0)
        {
            bytes[byteLength - 1] &= (byte)((1 << (8 - excessBits)) - 1);
        }

        return new BigInteger(bytes);
    }

    /// <summary>
    /// Tính nghịch đảo modulo: a^(-1) mod m — dùng Euclid Mở rộng.
    /// </summary>
    public static BigInteger ModInverse(BigInteger a, BigInteger m)
    {
        BigInteger m0 = m, y = 0, x = 1;

        if (m == 1) return 0;

        while (a > 1)
        {
            BigInteger q = a / m;
            BigInteger t = m;

            m = a % m;
            a = t;
            t = y;

            y = x - q * y;
            x = t;
        }

        if (x < 0) x += m0;

        return x;
    }

    /// <summary>
    /// Trả về thông tin khóa dạng String để hiển thị.
    /// </summary>
    public string GetKeyInfo()
    {
        if (N == null) return "Chưa sinh khóa.";
        return $"p  = {P}\nq  = {Q}\nn  = {N}\nφ(n) = {Phi}\ne  = {E}\nd  = {D}";
    }

    // ============================================================
    //  SETTER — để nhập khóa công khai từ bên ngoài (khi xác minh)
    // ============================================================

    public void SetPublicKey(string nStr, string eStr)
    {
        N = BigInteger.Parse(nStr.Trim());
        E = BigInteger.Parse(eStr.Trim());
    }

    public void SetPrivateKey(string dStr)
    {
        D = BigInteger.Parse(dStr.Trim());
    }
}

/// <summary>
/// JSON converter cho BigInteger (vì System.Text.Json không hỗ trợ mặc định).
/// </summary>
public class BigIntegerJsonConverter : JsonConverter<BigInteger?>
{
    public override BigInteger? Read(ref System.Text.Json.Utf8JsonReader reader, Type typeToConvert, System.Text.Json.JsonSerializerOptions options)
    {
        string? s = reader.GetString();
        if (string.IsNullOrEmpty(s)) return null;
        return BigInteger.Parse(s);
    }

    public override void Write(System.Text.Json.Utf8JsonWriter writer, BigInteger? value, System.Text.Json.JsonSerializerOptions options)
    {
        writer.WriteStringValue(value?.ToString() ?? "");
    }
}

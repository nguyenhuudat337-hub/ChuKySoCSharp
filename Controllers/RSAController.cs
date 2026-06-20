using Microsoft.AspNetCore.Mvc;
using RSACKS_CSharp.Models;
using System.Text;
using System.Text.Json;

namespace RSACKS_CSharp.Controllers;

/// <summary>
/// RSAController.cs
/// Xử lý các thao tác liên quan đến thuật toán chữ ký số RSA:
///  - Sinh khóa (tự động / thủ công)
///  - Ký văn bản (nhập trực tiếp / upload file)
///  - Xác minh chữ ký (nhập trực tiếp / upload file)
///  - Quản lý phiên và lịch sử hành động
///  - Xử lý lỗi logic
/// </summary>
public class RSAController : Controller
{
    private const string ModelKey = "rsaModel";
    private const string HistoryKey = "rsaHistory";

    // ============================================================
    //  GET — hiển thị trang chính
    // ============================================================
    [HttpGet]
    public IActionResult Index()
    {
        LoadSessionData();
        return View();
    }

    // ============================================================
    //  POST — xử lý tất cả các action
    // ============================================================
    [HttpPost]
    public async Task<IActionResult> Index(string action, IFormFile? messageFile,
        IFormFile? verifyMessageFile, IFormFile? verifySignatureFile)
    {
        var rsaModel = GetOrCreateModel();
        var history = GetOrCreateHistory();

        action ??= "";

        try
        {
            switch (action)
            {
                // ---- Sinh khóa tự động ----
                case "generateAuto":
                {
                    int bits = ParseBits(Request.Form["bits"], 512);
                    rsaModel.GenerateKeyAuto(bits);
                    SaveModel(rsaModel);

                    ViewBag.KeyInfo = rsaModel.GetKeyInfo();
                    ViewBag.PublicKey_N = rsaModel.N.ToString();
                    ViewBag.PublicKey_E = rsaModel.E.ToString();
                    ViewBag.PrivateKey_D = rsaModel.D.ToString();
                    ViewBag.SuccessMsg = "Sinh khóa tự động thành công!";
                    AddHistory(history, $"Sinh khóa tự động ({bits} bit): n={ShortStr(rsaModel.N)}");
                    break;
                }

                // ---- Sinh khóa thủ công ----
                case "generateManual":
                {
                    string? pStr = Request.Form["inputP"];
                    string? qStr = Request.Form["inputQ"];
                    rsaModel.GenerateKeyManual(pStr!, qStr!);
                    SaveModel(rsaModel);

                    ViewBag.KeyInfo = rsaModel.GetKeyInfo();
                    ViewBag.PublicKey_N = rsaModel.N.ToString();
                    ViewBag.PublicKey_E = rsaModel.E.ToString();
                    ViewBag.PrivateKey_D = rsaModel.D.ToString();
                    ViewBag.SuccessMsg = "Sinh khóa thủ công thành công!";
                    AddHistory(history, $"Sinh khóa thủ công: p={pStr}, q={qStr}");
                    break;
                }

                // ---- Ký văn bản ----
                case "sign":
                {
                    string message = await GetMessageFromRequest("message", messageFile);
                    if (string.IsNullOrWhiteSpace(message))
                        throw new ArgumentException("Văn bản không được để trống!");

                    // Cho phép nhập khóa ngoài nếu người dùng muốn dùng khóa khác
                    string? extD = Request.Form["extD"];
                    string? extN = Request.Form["extN"];
                    if (!string.IsNullOrWhiteSpace(extD) && !string.IsNullOrWhiteSpace(extN))
                    {
                        rsaModel.SetPublicKey(extN!, rsaModel.E?.ToString() ?? "65537");
                        rsaModel.SetPrivateKey(extD!);
                    }

                    string signature = rsaModel.Sign(message);

                    ViewBag.SignedMessage = message;
                    ViewBag.Signature = signature;
                    ViewBag.SuccessMsg = "Ký văn bản thành công!";
                    AddHistory(history, $"Ký văn bản: \"{ShortText(message)}\" → chữ ký: {ShortStr(signature)}");
                    break;
                }

                // ---- Xác minh chữ ký ----
                case "verify":
                {
                    string message = await GetMessageFromRequest("verifyMessage", verifyMessageFile);
                    string signature = await GetMessageFromRequest("verifySignature", verifySignatureFile);

                    if (string.IsNullOrWhiteSpace(message))
                        throw new ArgumentException("Văn bản xác minh không được để trống!");
                    if (string.IsNullOrWhiteSpace(signature))
                        throw new ArgumentException("Chữ ký không được để trống!");

                    // Cho phép nhập khóa công khai ngoài
                    string? extN = Request.Form["verifyN"];
                    string? extE = Request.Form["verifyE"];
                    if (!string.IsNullOrWhiteSpace(extN) && !string.IsNullOrWhiteSpace(extE))
                    {
                        rsaModel.SetPublicKey(extN!, extE!);
                    }

                    string result = rsaModel.Verify(message, signature);

                    ViewBag.VerifyResult = result;
                    ViewBag.VerifyMessage = message;
                    ViewBag.VerifySignature = signature;
                    ViewBag.IsValid = result == "Hợp lệ";
                    AddHistory(history, $"Xác minh: \"{ShortText(message)}\" → {result}");
                    break;
                }

                // ---- Xóa toàn bộ dữ liệu ----
                case "clearAll":
                {
                    HttpContext.Session.Remove(ModelKey);
                    HttpContext.Session.Remove(HistoryKey);
                    ViewBag.SuccessMsg = "Đã xóa toàn bộ dữ liệu phiên làm việc.";
                    rsaModel = new RSADigitalSignatureModel();
                    history = new List<string>();
                    break;
                }

                // ---- Xóa lịch sử ----
                case "clearHistory":
                {
                    history.Clear();
                    ViewBag.SuccessMsg = "Đã xóa lịch sử hành động.";
                    break;
                }

                default:
                    ViewBag.ErrorMsg = "Hành động không hợp lệ: " + action;
                    break;
            }
        }
        catch (ArgumentException ex)
        {
            ViewBag.ErrorMsg = "Lỗi đầu vào: " + ex.Message;
        }
        catch (InvalidOperationException ex)
        {
            ViewBag.ErrorMsg = "Lỗi trạng thái: " + ex.Message;
        }
        catch (Exception ex)
        {
            ViewBag.ErrorMsg = "Lỗi hệ thống: " + ex.Message;
        }

        // Lưu lịch sử và model vào session
        SaveModel(rsaModel);
        SaveHistory(history);
        ViewBag.History = history;

        // Giữ lại thông số khóa hiện tại để hiển thị
        if (rsaModel.N != null)
        {
            ViewBag.PublicKey_N = rsaModel.N.ToString();
            ViewBag.PublicKey_E = rsaModel.E?.ToString();
            if (rsaModel.D != null)
                ViewBag.PrivateKey_D = rsaModel.D.ToString();
        }

        return View();
    }

    // ============================================================
    //  HÀM HỖ TRỢ
    // ============================================================

    /// <summary>
    /// Lấy hoặc tạo mới RSADigitalSignatureModel từ session.
    /// </summary>
    private RSADigitalSignatureModel GetOrCreateModel()
    {
        var json = HttpContext.Session.GetString(ModelKey);
        if (!string.IsNullOrEmpty(json))
        {
            try
            {
                return JsonSerializer.Deserialize<RSADigitalSignatureModel>(json)
                       ?? new RSADigitalSignatureModel();
            }
            catch { }
        }
        return new RSADigitalSignatureModel();
    }

    /// <summary>
    /// Lưu model vào session.
    /// </summary>
    private void SaveModel(RSADigitalSignatureModel model)
    {
        var json = JsonSerializer.Serialize(model);
        HttpContext.Session.SetString(ModelKey, json);
    }

    /// <summary>
    /// Lấy hoặc tạo mới danh sách lịch sử từ session.
    /// </summary>
    private List<string> GetOrCreateHistory()
    {
        var json = HttpContext.Session.GetString(HistoryKey);
        if (!string.IsNullOrEmpty(json))
        {
            try
            {
                return JsonSerializer.Deserialize<List<string>>(json) ?? new List<string>();
            }
            catch { }
        }
        return new List<string>();
    }

    /// <summary>
    /// Lưu lịch sử vào session.
    /// </summary>
    private void SaveHistory(List<string> history)
    {
        var json = JsonSerializer.Serialize(history);
        HttpContext.Session.SetString(HistoryKey, json);
    }

    /// <summary>
    /// Load session data vào ViewBag cho GET request.
    /// </summary>
    private void LoadSessionData()
    {
        var model = GetOrCreateModel();
        var history = GetOrCreateHistory();

        if (model.N != null)
        {
            ViewBag.PublicKey_N = model.N.ToString();
            ViewBag.PublicKey_E = model.E?.ToString();
            if (model.D != null)
                ViewBag.PrivateKey_D = model.D.ToString();
        }

        ViewBag.History = history;
    }

    /// <summary>
    /// Thêm một bản ghi lịch sử (tối đa 50 bản ghi).
    /// </summary>
    private static void AddHistory(List<string> history, string entry)
    {
        string timestamp = DateTime.Now.ToString("HH:mm:ss");
        history.Insert(0, $"[{timestamp}] {entry}");
        if (history.Count > 50) history.RemoveAt(history.Count - 1);
    }

    /// <summary>
    /// Đọc nội dung văn bản từ form field hoặc file upload.
    /// Ưu tiên file upload nếu có nội dung.
    /// </summary>
    private async Task<string> GetMessageFromRequest(string fieldName, IFormFile? file)
    {
        // Thử đọc từ file upload
        if (file != null && file.Length > 0)
        {
            using var reader = new StreamReader(file.OpenReadStream(), Encoding.UTF8);
            return (await reader.ReadToEndAsync()).Trim();
        }

        // Fallback: đọc từ textarea
        string? val = Request.Form[fieldName];
        return val?.Trim() ?? "";
    }

    /// <summary>
    /// Parse số bit, fallback về giá trị mặc định.
    /// </summary>
    private static int ParseBits(string? bitsStr, int defaultVal)
    {
        if (int.TryParse(bitsStr, out int v))
        {
            return v >= 64 ? v : defaultVal;
        }
        return defaultVal;
    }

    /// <summary>
    /// Rút gọn chuỗi dài để hiển thị trong lịch sử.
    /// </summary>
    private static string ShortStr(object? obj)
    {
        if (obj == null) return "null";
        string s = obj.ToString()!;
        return s.Length > 20 ? s[..20] + "..." : s;
    }

    private static string ShortText(string? text)
    {
        if (text == null) return "";
        return text.Length > 40 ? text[..40] + "..." : text;
    }
}

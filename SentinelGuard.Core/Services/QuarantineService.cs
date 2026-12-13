using System.Security.Cryptography;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

/// <summary>
/// AES-256 Encrypted Quarantine Vault.
/// Neutralizes suspicious files by encrypting them into inert .sgq blobs,
/// deleting the original file, and storing full forensic metadata for safe restoration.
/// </summary>
public sealed class QuarantineService
{
    private readonly string _vaultDir;
    private readonly string _indexFile;
    private readonly object _lock = new();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public string VaultDirectory => _vaultDir;

    public QuarantineService(string appDataDirectory)
    {
        _vaultDir = Path.Combine(appDataDirectory, "Quarantine");
        _indexFile = Path.Combine(_vaultDir, "vault_index.json");
        Directory.CreateDirectory(_vaultDir);
    }

    public List<QuarantineRecord> GetAllRecords()
    {
        lock (_lock)
        {
            return LoadIndexUnsafe();
        }
    }

    public (bool Success, string Message, QuarantineRecord? Record) QuarantineFile(FileScanReport report)
    {
        if (!File.Exists(report.FilePath))
        {
            return (false, "找不到要隔離的目標檔案（可能已遭移動或由其他防毒處理）。", null);
        }

        try
        {
            var id = Guid.NewGuid().ToString("N");
            var vaultBlobPath = Path.Combine(_vaultDir, $"{id}.sgq");

            byte[] key = RandomNumberGenerator.GetBytes(32); // AES-256
            byte[] iv = RandomNumberGenerator.GetBytes(16);

            using (var aes = Aes.Create())
            {
                aes.Key = key;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using var src = new FileStream(report.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var dst = new FileStream(vaultBlobPath, FileMode.Create, FileAccess.Write, FileShare.None);
                using var crypto = new CryptoStream(dst, aes.CreateEncryptor(), CryptoStreamMode.Write);
                src.CopyTo(crypto);
            }

            // Remove read-only flag if present, then delete original file
            try
            {
                File.SetAttributes(report.FilePath, FileAttributes.Normal);
            }
            catch { }

            File.Delete(report.FilePath);

            var record = new QuarantineRecord
            {
                Id = id,
                OriginalPath = report.FilePath,
                OriginalFileName = report.FileName,
                VaultFilePath = vaultBlobPath,
                Sha256 = report.Sha256,
                OriginalSize = report.FileSize,
                RiskScore = report.RiskScore,
                ThreatLevel = report.ThreatLevel,
                DetectionSummary = report.Summary,
                Evidences = report.Evidences.ToList(),
                QuarantinedAtUtc = DateTime.UtcNow,
                KeyBase64 = Convert.ToBase64String(key),
                IvBase64 = Convert.ToBase64String(iv)
            };

            lock (_lock)
            {
                var list = LoadIndexUnsafe();
                list.Insert(0, record);
                SaveIndexUnsafe(list);
            }

            report.Quarantined = true;
            return (true, $"已加密隔離至保險庫: {record.OriginalFileName}", record);
        }
        catch (Exception ex)
        {
            return (false, $"隔離失敗: {ex.Message}", null);
        }
    }

    public (bool Success, string Message) RestoreFile(string recordId, string? overrideDestination = null)
    {
        lock (_lock)
        {
            var list = LoadIndexUnsafe();
            var record = list.FirstOrDefault(r => r.Id == recordId);
            if (record is null)
            {
                return (false, "找不到指定的隔離紀錄。");
            }

            if (!File.Exists(record.VaultFilePath))
            {
                return (false, "隔離加密檔遺失，無法還原。");
            }

            var targetPath = string.IsNullOrWhiteSpace(overrideDestination) ? record.OriginalPath : overrideDestination;
            var targetDir = Path.GetDirectoryName(targetPath);
            if (!string.IsNullOrEmpty(targetDir))
            {
                Directory.CreateDirectory(targetDir);
            }

            try
            {
                using var aes = Aes.Create();
                aes.Key = Convert.FromBase64String(record.KeyBase64);
                aes.IV = Convert.FromBase64String(record.IvBase64);
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using (var src = new FileStream(record.VaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read))
                using (var crypto = new CryptoStream(src, aes.CreateDecryptor(), CryptoStreamMode.Read))
                using (var dst = new FileStream(targetPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    crypto.CopyTo(dst);
                }

                // Verify integrity if SHA-256 was recorded
                if (!string.IsNullOrEmpty(record.Sha256))
                {
                    using var checkStream = File.OpenRead(targetPath);
                    var restoredHash = Convert.ToHexString(SHA256.HashData(checkStream)).ToLowerInvariant();
                    if (!restoredHash.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        return (false, "檔案已還原但雜湊值不符，請確認檔案完整性。");
                    }
                }

                File.Delete(record.VaultFilePath);
                list.Remove(record);
                SaveIndexUnsafe(list);
                return (true, $"已安全還原至: {targetPath}");
            }
            catch (Exception ex)
            {
                return (false, $"還原失敗: {ex.Message}");
            }
        }
    }

    public (bool Success, string Message) DeletePermanently(string recordId)
    {
        lock (_lock)
        {
            var list = LoadIndexUnsafe();
            var record = list.FirstOrDefault(r => r.Id == recordId);
            if (record is null)
            {
                return (false, "找不到指定的隔離紀錄。");
            }

            try
            {
                if (File.Exists(record.VaultFilePath))
                {
                    File.Delete(record.VaultFilePath);
                }
                list.Remove(record);
                SaveIndexUnsafe(list);
                return (true, $"已永久刪除: {record.OriginalFileName}");
            }
            catch (Exception ex)
            {
                return (false, $"刪除失敗: {ex.Message}");
            }
        }
    }

    private List<QuarantineRecord> LoadIndexUnsafe()
    {
        if (!File.Exists(_indexFile)) return [];
        try
        {
            var json = File.ReadAllText(_indexFile);
            return JsonSerializer.Deserialize<List<QuarantineRecord>>(json) ?? [];
        }
        catch
        {
            return [];
        }
    }

    private void SaveIndexUnsafe(List<QuarantineRecord> records)
    {
        var json = JsonSerializer.Serialize(records, JsonOpts);
        File.WriteAllText(_indexFile, json);
    }
}

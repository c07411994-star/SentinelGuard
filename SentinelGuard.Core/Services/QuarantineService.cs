using System.Buffers;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using SentinelGuard.Core.Models;

namespace SentinelGuard.Core.Services;

/// <summary>
/// AES-256 Encrypted Quarantine Vault.
/// Neutralizes suspicious files by encrypting them into inert .sgq blobs,
/// deleting the original file, and storing full forensic metadata for safe integrity-verified restoration.
/// </summary>
public sealed class QuarantineService
{
    private readonly string _vaultDir;
    private readonly string _vaultDirFullWithSep;
    private readonly string _indexFile;
    private readonly string _lockFile;
    private static readonly TimeSpan VaultLockWait = TimeSpan.FromSeconds(5);
    private readonly object _lock = new();
    private static readonly JsonSerializerOptions JsonOpts = new() { WriteIndented = true };

    public string VaultDirectory => _vaultDir;

    public QuarantineService(string appDataDirectory)
    {
        _vaultDir = Path.GetFullPath(Path.Combine(appDataDirectory, "Quarantine"));
        _vaultDirFullWithSep = Path.TrimEndingDirectorySeparator(_vaultDir) + Path.DirectorySeparatorChar;
        _indexFile = Path.Combine(_vaultDir, "vault_index.json");
        _lockFile = Path.Combine(_vaultDir, "vault.lock");
        Directory.CreateDirectory(_vaultDir);
    }

    public List<QuarantineRecord> GetAllRecords()
    {
        lock (_lock)
        {
            // The index is replaced in one step, so it can be read without the lock. Only repairing it needs the lock.
            using var vaultLock = TryLockVault(TimeSpan.FromSeconds(1));
            return LoadIndexUnsafe(mayRepair: vaultLock is not null);
        }
    }

    /// <summary>
    /// Excludes other processes from the vault while the index is read, changed and written: the one that writes
    /// last would otherwise drop the other's record, and with it the only decryption key.
    /// </summary>
    private FileStream LockVault() => TryLockVault(VaultLockWait)
        ?? throw new IOException("隔離保險庫正由另一個 SentinelGuard 使用中，請稍後再試。");

    private FileStream? TryLockVault(TimeSpan wait)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                Directory.CreateDirectory(_vaultDir);
                return new FileStream(_lockFile, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                if (clock.Elapsed >= wait) return null;
                Thread.Sleep(50);
            }
        }
    }

    public (bool Success, string Message, QuarantineRecord? Record) QuarantineFile(FileScanReport report)
    {
        if (report is null || string.IsNullOrWhiteSpace(report.FilePath) || !File.Exists(report.FilePath))
        {
            return (false, "找不到要隔離的目標檔案（可能已遭移動或由其他防毒處理）。", null);
        }

        string fullSourcePath;
        try
        {
            fullSourcePath = Path.GetFullPath(report.FilePath);
        }
        catch
        {
            return (false, "目標檔案路徑無效。", null);
        }

        if (IsPathInsideVault(fullSourcePath))
        {
            return (false, "目標檔案已位於隔離保險庫內，無需重複隔離。", null);
        }

        var selfPath = Environment.ProcessPath;
        if (!string.IsNullOrEmpty(selfPath) &&
            fullSourcePath.Equals(Path.GetFullPath(selfPath), StringComparison.OrdinalIgnoreCase))
        {
            return (false, "安全護欄攔截：禁止隔離 SentinelGuard 自身執行檔。", null);
        }

        var id = Guid.NewGuid().ToString("N");
        var vaultBlobPath = Path.Combine(_vaultDir, $"{id}.sgq");
        bool committed = false;

        try
        {
            Directory.CreateDirectory(_vaultDir);
            byte[] key = RandomNumberGenerator.GetBytes(32); // AES-256
            byte[] iv = RandomNumberGenerator.GetBytes(16);
            string computedSha256;
            long encryptedSourceSize = 0;

            byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
            try
            {
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                using var aes = Aes.Create();
                aes.Key = key;
                aes.IV = iv;
                aes.Mode = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using var src = new FileStream(fullSourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var dst = new FileStream(vaultBlobPath, FileMode.Create, FileAccess.Write, FileShare.None);
                using var crypto = new CryptoStream(dst, aes.CreateEncryptor(), CryptoStreamMode.Write);

                int read;
                while ((read = src.Read(buffer, 0, buffer.Length)) > 0)
                {
                    hasher.AppendData(buffer, 0, read);
                    crypto.Write(buffer, 0, read);
                    encryptedSourceSize += read;
                }
                crypto.FlushFinalBlock();
                // The original is deleted next, so the only other copy must not still be in the OS cache
                dst.Flush(flushToDisk: true);
                computedSha256 = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(buffer);
            }

            // Always record the hash of the bytes actually vaulted: the file may have changed since it was
            // scanned, and a stale report hash would make the integrity check reject every later restore.
            var sha256ToStore = computedSha256;
            var record = new QuarantineRecord
            {
                Id = id,
                OriginalPath = fullSourcePath,
                OriginalFileName = string.IsNullOrWhiteSpace(report.FileName) ? Path.GetFileName(fullSourcePath) : report.FileName,
                VaultFilePath = vaultBlobPath,
                Sha256 = sha256ToStore,
                OriginalSize = encryptedSourceSize,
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
                using var vaultLock = LockVault();
                // The decryption key lives only in the index, so it must be on disk BEFORE the original is
                // deleted. Otherwise a failed index write would destroy the user's file for good.
                var list = LoadIndexUnsafe(mayRepair: true);
                list.Insert(0, record);
                SaveIndexUnsafe(list);
                committed = true;

                try
                {
                    // File.Delete refuses read-only files
                    try { File.SetAttributes(fullSourcePath, FileAttributes.Normal); } catch { }
                    File.Delete(fullSourcePath);
                }
                catch
                {
                    list.Remove(record);
                    SaveIndexUnsafe(list);
                    committed = false;
                    throw;
                }
            }

            report.Sha256 = sha256ToStore;
            report.Quarantined = true;
            return (true, $"已加密隔離至保險庫: {record.OriginalFileName}", record);
        }
        catch (Exception ex)
        {
            if (!committed && File.Exists(vaultBlobPath))
            {
                try { File.Delete(vaultBlobPath); } catch { }
            }
            return (false, $"隔離失敗: {ex.Message}", null);
        }
    }

    public (bool Success, string Message) RestoreFile(string recordId, string? overrideDestination = null)
    {
        try
        {
            return RestoreFileCore(recordId, overrideDestination);
        }
        catch (Exception ex)
        {
            return (false, $"還原失敗: {ex.Message}");
        }
    }

    private (bool Success, string Message) RestoreFileCore(string recordId, string? overrideDestination)
    {
        lock (_lock)
        {
            using var vaultLock = LockVault();
            var list = LoadIndexUnsafe(mayRepair: true);
            var record = list.FirstOrDefault(r => r.Id == recordId);
            if (record is null)
            {
                return (false, "找不到指定的隔離紀錄。");
            }

            if (!IsPathInsideVault(record.VaultFilePath) || !File.Exists(record.VaultFilePath))
            {
                return (false, "隔離加密檔遺失或路徑異常，無法還原。");
            }

            string requestedTarget = string.IsNullOrWhiteSpace(overrideDestination) ? record.OriginalPath : overrideDestination;
            if (string.IsNullOrWhiteSpace(requestedTarget))
            {
                return (false, "還原目標路徑無效。");
            }

            string actualTargetPath;
            bool allowOverwrite = !string.IsNullOrWhiteSpace(overrideDestination);
            try
            {
                actualTargetPath = Path.GetFullPath(requestedTarget);
                if (!allowOverwrite && File.Exists(actualTargetPath))
                {
                    actualTargetPath = ResolveNonCollidingPath(actualTargetPath);
                }
            }
            catch (Exception ex)
            {
                return (false, $"還原目標路徑無效: {ex.Message}");
            }

            var targetDir = Path.GetDirectoryName(actualTargetPath);
            if (!string.IsNullOrEmpty(targetDir))
            {
                Directory.CreateDirectory(targetDir);
            }

            string tempRestorePath = Path.Combine(_vaultDir, $".restore_{Guid.NewGuid():N}.tmp");
            try
            {
                byte[] key = Convert.FromBase64String(record.KeyBase64 ?? string.Empty);
                byte[] iv = Convert.FromBase64String(record.IvBase64 ?? string.Empty);
                if (key.Length != 32 || iv.Length != 16)
                {
                    return (false, "隔離紀錄金鑰格式損毀，無法安全解密。");
                }

                string restoredHash;
                byte[] buffer = ArrayPool<byte>.Shared.Rent(64 * 1024);
                try
                {
                    using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    using var aes = Aes.Create();
                    aes.Key = key;
                    aes.IV = iv;
                    aes.Mode = CipherMode.CBC;
                    aes.Padding = PaddingMode.PKCS7;

                    using var src = new FileStream(record.VaultFilePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                    using var crypto = new CryptoStream(src, aes.CreateDecryptor(), CryptoStreamMode.Read);
                    using var dst = new FileStream(tempRestorePath, FileMode.CreateNew, FileAccess.Write, FileShare.None);

                    int read;
                    while ((read = crypto.Read(buffer, 0, buffer.Length)) > 0)
                    {
                        hasher.AppendData(buffer, 0, read);
                        dst.Write(buffer, 0, read);
                    }
                    restoredHash = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }

                // Verify integrity BEFORE touching the destination path
                if (!string.IsNullOrWhiteSpace(record.Sha256) &&
                    !restoredHash.Equals(record.Sha256, StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteFile(tempRestorePath);
                    return (false, "安全攔截：隔離檔雜湊值不符，疑似遭竄改或損毀，已中止還原。");
                }

                File.Move(tempRestorePath, actualTargetPath, overwrite: allowOverwrite);
                tempRestorePath = string.Empty;

                list.Remove(record);
                SaveIndexUnsafe(list);
                TryDeleteFile(record.VaultFilePath);

                bool renamedForConflict = !allowOverwrite &&
                    !actualTargetPath.Equals(Path.GetFullPath(record.OriginalPath), StringComparison.OrdinalIgnoreCase);
                return (true, renamedForConflict
                    ? $"原路徑已有同名檔案，已安全還原至: {actualTargetPath}"
                    : $"已安全還原至: {actualTargetPath}");
            }
            catch (CryptographicException)
            {
                TryDeleteFile(tempRestorePath);
                return (false, "安全攔截：隔離檔解密失敗（可能已損毀或遭竄改），已中止還原。");
            }
            catch (Exception ex)
            {
                TryDeleteFile(tempRestorePath);
                return (false, $"還原失敗: {ex.Message}");
            }
        }
    }

    public (bool Success, string Message) DeletePermanently(string recordId)
    {
        try
        {
            return DeletePermanentlyCore(recordId);
        }
        catch (Exception ex)
        {
            return (false, $"刪除失敗: {ex.Message}");
        }
    }

    private (bool Success, string Message) DeletePermanentlyCore(string recordId)
    {
        lock (_lock)
        {
            using var vaultLock = LockVault();
            var list = LoadIndexUnsafe(mayRepair: true);
            var record = list.FirstOrDefault(r => r.Id == recordId);
            if (record is null)
            {
                return (false, "找不到指定的隔離紀錄。");
            }

            if (IsPathInsideVault(record.VaultFilePath) && File.Exists(record.VaultFilePath))
            {
                File.Delete(record.VaultFilePath);
            }
            list.Remove(record);
            SaveIndexUnsafe(list);
            return (true, $"已永久刪除: {record.OriginalFileName}");
        }
    }

    private bool IsPathInsideVault(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            var full = Path.GetFullPath(path);
            return full.StartsWith(_vaultDirFullWithSep, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    private static string ResolveNonCollidingPath(string targetPath)
    {
        var dir = Path.GetDirectoryName(targetPath) ?? string.Empty;
        var nameWithoutExt = Path.GetFileNameWithoutExtension(targetPath);
        var ext = Path.GetExtension(targetPath);
        for (int i = 1; i <= 1000; i++)
        {
            var candidate = Path.Combine(dir, $"{nameWithoutExt}_restored_{i}{ext}");
            if (!File.Exists(candidate))
            {
                return candidate;
            }
        }
        return Path.Combine(dir, $"{nameWithoutExt}_restored_{Guid.NewGuid():N}{ext}");
    }

    private static void TryDeleteFile(string? path)
    {
        if (string.IsNullOrEmpty(path)) return;
        try
        {
            if (File.Exists(path)) File.Delete(path);
        }
        catch { }
    }

    /// <param name="mayRepair">Only while holding the vault lock.</param>
    private List<QuarantineRecord> LoadIndexUnsafe(bool mayRepair)
    {
        if (TryReadIndex(_indexFile, out var records)) return records;

        bool recovered = TryReadIndex(IndexBackupFile, out records);
        if (!mayRepair) return records;

        // The index holds the only copy of every decryption key. Never let a damaged index be silently replaced:
        // move it aside for recovery (or fail), and continue with the last good backup.
        MoveDamagedAside(_indexFile);
        if (!recovered)
        {
            MoveDamagedAside(IndexBackupFile);
            return records;
        }
        // If this fails, the backup is still there for the next attempt
        try { SaveIndexUnsafe(records); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return records;
    }

    private static void MoveDamagedAside(string path)
    {
        if (File.Exists(path)) File.Move(path, $"{path}.corrupt-{DateTime.UtcNow:yyyyMMddHHmmssfff}");
    }

    private string IndexBackupFile => _indexFile + ".bak";

    private static bool TryReadIndex(string path, out List<QuarantineRecord> records)
    {
        records = [];

        string json;
        try
        {
            json = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
        // Any other I/O error (e.g. a lock or missing permission) propagates: treating it as "no records" would lose keys.

        try
        {
            if (JsonSerializer.Deserialize<List<QuarantineRecord>>(json) is not { } parsed) return false;
            records = parsed;
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private void ReplaceIndex(string newIndex)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                File.Move(newIndex, _indexFile, overwrite: true);
                return;
            }
            catch (Exception ex) when (attempt < 10 && ex is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(50); // another process is reading the old index at this moment
            }
        }
    }

    private void SaveIndexUnsafe(List<QuarantineRecord> records)
    {
        Directory.CreateDirectory(_vaultDir);
        var json = JsonSerializer.Serialize(records, JsonOpts);
        var tmpPath = $"{_indexFile}.{Guid.NewGuid():N}.tmp";
        try
        {
            // Flush through the OS cache: after a power loss a renamed but unwritten index would be all zeroes
            using (var stream = new FileStream(tmpPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(System.Text.Encoding.UTF8.GetBytes(json));
                stream.Flush(flushToDisk: true);
            }
            ReplaceIndex(tmpPath);
            tmpPath = string.Empty;

            // Only after the index is committed, so the backup never holds a record whose quarantine failed
            try { File.Copy(_indexFile, IndexBackupFile, overwrite: true); } catch { }
        }
        finally
        {
            TryDeleteFile(tmpPath);
        }
    }
}

using RdpMonitorApp;

namespace RdpConrol.Tests;

public class EventLoggerTests
{
    [Fact]
    public void Log_WritesFile_AndSurvivesDispose()
    {
        string directory = Path.Combine(Path.GetTempPath(), "RdpConrolTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var logger = new EventLogger(directory, "Test"))
            {
                logger.Log("first");
                logger.Log("second");
            }

            string expectedFile = Path.Combine(directory, $"Test_{DateTime.Now:yyyy-MM-dd}.log");
            Assert.True(File.Exists(expectedFile));
            string content = File.ReadAllText(expectedFile);
            Assert.Contains("first", content);
            Assert.Contains("second", content);

            using (var afterDispose = new EventLogger(directory, "Test"))
            {
                afterDispose.Log("after");
            }

            Assert.Contains("after", File.ReadAllText(expectedFile));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void SecondLogger_ForSameJournal_IsRejected_AndCannotWriteToFile()
    {
        string directory = Path.Combine(Path.GetTempPath(), "RdpConrolTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            using var first = new EventLogger(directory, "Test");
            first.Log("from the first writer");

            LogWriterAlreadyOwnedException error = Assert.Throws<LogWriterAlreadyOwnedException>(
                () => new EventLogger(directory, "Test"));

            Assert.Equal(Path.Combine(directory, "Test.writer.lock"), error.LockFilePath);
            Assert.Contains($"PID {Environment.ProcessId}", error.OwnerDescription);
            Assert.Contains("уже занят другим экземпляром", error.Message);

            first.Log("the first writer is still active");

            string expectedFile = Path.Combine(directory, $"Test_{DateTime.Now:yyyy-MM-dd}.log");
            string[] lines = ReadAllLinesShared(expectedFile);
            Assert.Equal(2, lines.Length);
            Assert.Contains("from the first writer", lines[0]);
            Assert.Contains("the first writer is still active", lines[1]);
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void StaleLeaseFile_IsReclaimed_WhenNoWriterHoldsIt()
    {
        string directory = Path.Combine(Path.GetTempPath(), "RdpConrolTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(directory);
            File.WriteAllText(
                Path.Combine(directory, "Test.writer.lock"),
                "PID 999999, запущен 2000-01-01 00:00:00" + Environment.NewLine);

            using (var logger = new EventLogger(directory, "Test"))
            {
                logger.Log("after an unclean shutdown");
                Assert.Contains(
                    $"PID {Environment.ProcessId}",
                    ReadAllTextShared(Path.Combine(directory, "Test.writer.lock")));
            }

            string expectedFile = Path.Combine(directory, $"Test_{DateTime.Now:yyyy-MM-dd}.log");
            Assert.Contains("after an unclean shutdown", File.ReadAllText(expectedFile));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void DifferentLogPrefixes_CanHaveIndependentWriters_InOneDirectory()
    {
        string directory = Path.Combine(Path.GetTempPath(), "RdpConrolTests_" + Guid.NewGuid().ToString("N"));
        try
        {
            using var first = new EventLogger(directory, "First");
            using var second = new EventLogger(directory, "Second");

            first.Log("first journal");
            second.Log("second journal");

            string firstFile = Path.Combine(directory, $"First_{DateTime.Now:yyyy-MM-dd}.log");
            string secondFile = Path.Combine(directory, $"Second_{DateTime.Now:yyyy-MM-dd}.log");
            Assert.Contains("first journal", ReadAllTextShared(firstFile));
            Assert.DoesNotContain("second journal", ReadAllTextShared(firstFile));
            Assert.Contains("second journal", ReadAllTextShared(secondFile));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    private static string ReadAllTextShared(string path)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static string[] ReadAllLinesShared(string path)
    {
        using var reader = new StringReader(ReadAllTextShared(path));
        var lines = new List<string>();
        while (reader.ReadLine() is { } line)
            lines.Add(line);
        return lines.ToArray();
    }
}

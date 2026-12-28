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
}

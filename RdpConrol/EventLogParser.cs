using System.Diagnostics.Eventing.Reader;
using System.Xml.Linq;

namespace RdpMonitorApp
{
    public static class EventLogParser
    {
        /// <summary>
        /// Извлекает все поля Data из XML-события Windows один раз.
        /// Пример: Name="IpAddress" → значение внутри тега.
        /// </summary>
        public static Dictionary<string, string> GetEventData(EventRecord record)
        {
            var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var xml = record.ToXml();
                var doc = XDocument.Parse(xml);
                XNamespace ns = "http://schemas.microsoft.com/win/2004/08/events/event";

                foreach (var element in doc.Descendants(ns + "Data"))
                {
                    var nameAttr = element.Attribute("Name");
                    if (nameAttr == null || string.IsNullOrWhiteSpace(nameAttr.Value))
                        continue;

                    string value = element.Value.Trim();
                    result[nameAttr.Value] = string.IsNullOrEmpty(value) ? "-" : value;
                }
            }
            catch (Exception)
            {
                // В случае ошибки парсинга (например, битый XML) возвращаем то, что успели прочитать.
            }

            return result;
        }
    }
}

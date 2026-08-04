using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Xml.Linq;
using System.Diagnostics.Eventing.Reader;

public static class EventLogParser
{
    /// <summary>
    /// Безопасно извлекает значение поля из XML-события Windows по имени Data-элемента.
    /// Пример: Name="IpAddress" → вернёт значение внутри тега.
    /// </summary>
    public static string GetDataFromEvent(EventRecord record, string dataName)
    {
        try
        {
            // record.ToXml() возвращает XML-строку события
            var xml = record.ToXml();
            var doc = XDocument.Parse(xml);
            //Console.WriteLine(doc);

            // Пространство имён в событиях Windows
            const string ns = "http://schemas.microsoft.com/win/2004/08/events/event";
            XNamespace nsX = ns;

            // Ищем элемент Data с атрибутом Name=dataName (регистронезависимо)
            var element = doc.Descendants(nsX + "Data")
                .FirstOrDefault(d =>
                {
                    var nameAttr = d.Attribute("Name");
                    return nameAttr != null &&
                           nameAttr.Value.Equals(dataName, StringComparison.OrdinalIgnoreCase);
                });

            if (element == null || string.IsNullOrEmpty(element.Value))
                return "-";

            var value = element.Value.Trim();
            return string.IsNullOrEmpty(value) ? "-" : value;
        }
        catch (Exception)
        {
            // В случае ошибки парсинга (например, битый XML) возвращаем безопасный дефолт
            return "-";
        }
    }
}


// Headless ETL analysis extension for PerfView 3.2.6.
// Build and usage: windows-cpu-stacks.md. Raw exports stay out of Git.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Xml;
using PerfViewExtensibility;
using Microsoft.Diagnostics.Tracing.Stacks;

public class Commands : CommandEnvironment
{
    public void Export(string file, string output)
    {
        using (var etl = OpenETLFile(file))
        {
            var process = etl.Processes.LastProcessWithName("bald");
            if (process == null)
                throw new InvalidOperationException("The trace contains no Bald process.");
            etl.SetFilterProcess(process);
            var stacks = etl.CPUStacks();
            stacks.LookupWarmSymbols(1);
            var source = stacks.StackSource;

            using (var writer = XmlWriter.Create(output, new XmlWriterSettings { Indent = false }))
            {
                writer.WriteStartElement("Profile");
                writer.WriteAttributeString("LostEvents", etl.TraceLog.EventsLost.ToString());
                var seen = new HashSet<int>();
                var frames = new HashSet<int>();
                source.ForEach(delegate(StackSourceSample sample)
                {
                    // Filtered sources have sparse indices. Only visit sampled chains.
                    var index = sample.StackIndex;
                    while ((int)index >= 0 && seen.Add((int)index))
                    {
                        var frame = source.GetFrameIndex(index);
                        var caller = source.GetCallerIndex(index);
                        if (frames.Add((int)frame))
                        {
                            writer.WriteStartElement("F");
                            writer.WriteAttributeString("id", ((int)frame).ToString());
                            writer.WriteString(source.GetFrameName(frame, false));
                            writer.WriteEndElement();
                        }
                        writer.WriteStartElement("S");
                        writer.WriteAttributeString("id", ((int)index).ToString());
                        writer.WriteAttributeString("frame", ((int)frame).ToString());
                        writer.WriteAttributeString("caller", ((int)caller).ToString());
                        writer.WriteEndElement();
                        index = caller;
                    }
                    writer.WriteStartElement("P");
                    writer.WriteAttributeString("stack", ((int)sample.StackIndex).ToString());
                    writer.WriteAttributeString("time", sample.TimeRelativeMSec.ToString(CultureInfo.InvariantCulture));
                    writer.WriteAttributeString("metric", sample.Metric.ToString(CultureInfo.InvariantCulture));
                    writer.WriteEndElement();
                });
                writer.WriteEndElement();
            }
        }
    }
}

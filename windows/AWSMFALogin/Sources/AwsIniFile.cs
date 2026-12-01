using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace AWSMFALogin.Sources;

/// <summary>
/// Minimal AWS-style INI reader/writer. Preserves section and key order so unrelated
/// profiles in <c>~/.aws/credentials</c> are not reshuffled when we save.
/// </summary>
internal sealed class AwsIniFile
{
    public List<Section> Sections { get; } = new();

    public sealed class Section
    {
        public string Name { get; }
        public List<KeyValuePair<string, string>> Keys { get; } = new();

        public Section(string name) => Name = name;
    }

    public static AwsIniFile Load(string path)
    {
        var ini = new AwsIniFile();
        if (!File.Exists(path)) return ini;
        var text = File.ReadAllText(path, Encoding.UTF8);
        return Parse(text);
    }

    public static AwsIniFile Parse(string contents)
    {
        var ini = new AwsIniFile();
        Section? current = null;
        foreach (var rawLine in contents.Split('\n'))
        {
            var line = rawLine.Trim().TrimEnd('\r');
            if (line.Length == 0) continue;
            if (line[0] == '#' || line[0] == ';') continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                var name = line.Substring(1, line.Length - 2).Trim();
                current = new Section(name);
                ini.Sections.Add(current);
                continue;
            }
            if (current is null) continue;
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            var key = line.Substring(0, eq).Trim();
            var value = line.Substring(eq + 1).Trim();
            if (key.Length == 0) continue;
            current.Keys.Add(new KeyValuePair<string, string>(key, value));
        }
        return ini;
    }

    public Dictionary<string, string> MergedKeys(string sectionName)
    {
        var result = new Dictionary<string, string>(StringComparer.Ordinal);
        var section = Sections.Find(s => s.Name == sectionName);
        if (section is null) return result;
        foreach (var kv in section.Keys)
        {
            // Last value wins, like configparser.
            result[kv.Key] = kv.Value;
        }
        return result;
    }

    public void SetSection(string name, IDictionary<string, string> incoming)
    {
        if (incoming.Count == 0) return;
        var section = Sections.Find(s => s.Name == name);
        if (section is null)
        {
            section = new Section(name);
            // Stable section ordering for newly-created sections.
            var keys = new List<string>(incoming.Keys);
            keys.Sort(StringComparer.Ordinal);
            foreach (var k in keys)
            {
                section.Keys.Add(new KeyValuePair<string, string>(k, incoming[k]));
            }
            Sections.Add(section);
            return;
        }

        var positions = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < section.Keys.Count; i++)
        {
            positions[section.Keys[i].Key] = i;
        }

        foreach (var kv in incoming)
        {
            if (positions.TryGetValue(kv.Key, out var idx))
            {
                section.Keys[idx] = new KeyValuePair<string, string>(kv.Key, kv.Value);
            }
            else
            {
                section.Keys.Add(new KeyValuePair<string, string>(kv.Key, kv.Value));
                positions[kv.Key] = section.Keys.Count - 1;
            }
        }
    }

    public void RemoveKeys(string sectionName, IEnumerable<string> keysToRemove)
    {
        var section = Sections.Find(s => s.Name == sectionName);
        if (section is null) return;
        var removeSet = new HashSet<string>(keysToRemove, StringComparer.Ordinal);
        section.Keys.RemoveAll(kv => removeSet.Contains(kv.Key));
    }

    /// <summary>
    /// Remove an entire section by name (no-op if it doesn't exist). Returns <c>true</c>
    /// when a section was actually removed so callers can report accurately.
    /// </summary>
    public bool RemoveSection(string name)
    {
        var before = Sections.Count;
        Sections.RemoveAll(s => s.Name == name);
        return Sections.Count != before;
    }

    /// <summary>True when a section with <paramref name="name"/> exists.</summary>
    public bool HasSection(string name) => Sections.Exists(s => s.Name == name);

    public string Render()
    {
        var sb = new StringBuilder();
        for (int i = 0; i < Sections.Count; i++)
        {
            if (i > 0) sb.Append('\n');
            sb.Append('[').Append(Sections[i].Name).Append("]\n");
            foreach (var kv in Sections[i].Keys)
            {
                sb.Append(kv.Key).Append(" = ").Append(kv.Value).Append('\n');
            }
        }
        return sb.ToString();
    }

    /// <summary>
    /// Write the file atomically. We deliberately do not change ACLs here — the file inherits
    /// the user's <c>~\.aws\</c> permissions, which on a single-user Windows account is private.
    /// </summary>
    public void SaveAtomic(string path)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = Path.Combine(dir ?? ".", $".aws-mfa-login-{Guid.NewGuid():N}.tmp");
        File.WriteAllText(tmp, Render(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        if (File.Exists(path))
        {
            File.Replace(tmp, path, destinationBackupFileName: null);
        }
        else
        {
            File.Move(tmp, path);
        }
    }
}

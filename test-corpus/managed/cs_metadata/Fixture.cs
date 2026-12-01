using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;

namespace Known.Metadata;

public class Outer<T> where T : notnull
{
    public class Inner<U>
    {
        public Dictionary<T, U> Entries { get; } = new();
        public event Action<U>? Changed;

        public void Add(T key, U value)
        {
            Entries.Add(key, value);
            Changed?.Invoke(value);
        }
    }

    public class Leaf { }
}

public static class Fixture
{
    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern uint GetCurrentProcessId();

    public static Outer<int>.Inner<string> Identity(Outer<int>.Inner<string> value) => value;

    public static Outer<string>.Leaf NestedWithoutOwnArguments(Outer<string>.Leaf value) => value;

    public static Dictionary<int, string>.Enumerator ExternalNested(Dictionary<int, string> source) =>
        source.GetEnumerator();

    public static T Echo<T>(T value) => value;

    public static string UseGenerics() => Echo("metadata π");

    public static int Locals(string[] input)
    {
        var count = 0;
        try
        {
            foreach (string value in input)
                count += value.Length;
        }
        catch (ArgumentException)
        {
            count = -1;
        }
        return count;
    }

    public static ReadOnlySpan<byte> FieldData => [3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8];
}

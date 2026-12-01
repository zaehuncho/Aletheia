using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Security.Cryptography;
using System.Text.Json;

static class Win32Catalog
{
    const int X86AndX64 = 3;
    const string AttributeNamespace = "Windows.Win32.Foundation.Metadata";

    static int Main(string[] args)
    {
        if (args.Length != 4)
        {
            Console.Error.WriteLine("Usage: Win32Catalog <winmd> <package-version> <expected-winmd-sha256> <output-dir>");
            return 2;
        }

        using var input = File.OpenRead(args[0]);
        string digest = Convert.ToHexString(SHA256.HashData(input)).ToLowerInvariant();
        if (!StringComparer.OrdinalIgnoreCase.Equals(digest, args[2]))
            throw new InvalidDataException("WinMD bytes do not match the expected SHA-256.");
        input.Position = 0;
        using var pe = new PEReader(input);
        var reader = pe.GetMetadataReader(MetadataReaderOptions.None);
        var provider = new TypeNames();
        var enums = ReadEnums(reader, provider);
        var imports = ReadImports(reader, provider, enums);

        Directory.CreateDirectory(args[3]);
        using (var output = Writer(args[3], "imports.tsv"))
        {
            foreach (var (key, variants) in imports)
            {
                output.Write(key);
                output.Write('\t');
                output.WriteLine(JsonSerializer.Serialize(variants));
            }
        }
        var usedEnums = imports.Values.SelectMany(variants => variants)
            .SelectMany(variant => (object?[][])variant[4]!)
            .Where(parameter => parameter.Length == 3).Select(parameter => (string)parameter[2]!)
            .ToHashSet(StringComparer.Ordinal);
        using (var output = Writer(args[3], "enums.tsv"))
        {
            foreach (var (name, variants) in enums)
            {
                if (!usedEnums.Contains(name))
                    continue;
                output.Write(name);
                output.Write('\t');
                output.WriteLine(JsonSerializer.Serialize(variants));
            }
        }
        using (var output = Writer(args[3], "provenance.json"))
        {
            output.WriteLine(JsonSerializer.Serialize(new
            {
                package = "Microsoft.Windows.SDK.Win32Metadata",
                version = args[1],
                winmd_sha256 = digest,
                module_mvid = reader.GetGuid(reader.GetModuleDefinition().Mvid),
                import_keys = imports.Count,
                method_variants = imports.Values.Sum(variants => variants.Count),
                associated_enums = usedEnums.Count,
            }, new JsonSerializerOptions { WriteIndented = true }));
        }
        return 0;
    }

    static StreamWriter Writer(string directory, string name) =>
        new(Path.Combine(directory, name)) { NewLine = "\n" };

    static SortedDictionary<string, List<object?[]>> ReadImports(
        MetadataReader reader, TypeNames provider, SortedDictionary<string, List<object[]>> enums)
    {
        var imports = new SortedDictionary<string, List<object?[]>>(StringComparer.Ordinal);
        foreach (var typeHandle in reader.TypeDefinitions)
        {
            var type = reader.GetTypeDefinition(typeHandle);
            int typeArch = Architecture(reader, type.GetCustomAttributes());
            if (typeArch == 0)
                continue;
            var ns = reader.GetString(type.Namespace);
            foreach (var handle in type.GetMethods())
            {
                var method = reader.GetMethodDefinition(handle);
                if ((method.Attributes & MethodAttributes.PinvokeImpl) == 0)
                    continue;
                int arch = typeArch & Architecture(reader, method.GetCustomAttributes());
                if (arch == 0)
                    continue;
                var import = method.GetImport();
                if (import.Module.IsNil)
                    continue;
                var library = reader.GetString(reader.GetModuleReference(import.Module).Name).ToLowerInvariant();
                if (library.EndsWith(".dll", StringComparison.Ordinal))
                    library = library[..^4];
                var name = import.Name.IsNil ? reader.GetString(method.Name) : reader.GetString(import.Name);
                if (library.Length == 0 || name.Length == 0 || !SafeKey(library) || !SafeKey(name))
                    continue;

                var signature = method.DecodeSignature(provider, null);
                var parameters = method.GetParameters().Select(reader.GetParameter)
                    .Where(parameter => parameter.SequenceNumber != 0)
                    .ToDictionary(parameter => parameter.SequenceNumber);
                var arguments = new object?[signature.ParameterTypes.Length][];
                for (int position = 1; position <= arguments.Length; position++)
                {
                    var parameterType = signature.ParameterTypes[position - 1];
                    string nameAtPosition = $"arg{position}";
                    string? associated = parameterType.Key;
                    if (parameters.TryGetValue(position, out var parameter))
                    {
                        if (!parameter.Name.IsNil)
                            nameAtPosition = reader.GetString(parameter.Name);
                        if (associated is null || !enums.ContainsKey(associated))
                        {
                            var attribute = FindAttribute(reader, parameter.GetCustomAttributes(),
                                AttributeNamespace, "AssociatedEnumAttribute");
                            if (attribute is { } enumAttribute)
                            {
                                var data = reader.GetBlobReader(enumAttribute.Value);
                                RequireProlog(ref data);
                                var enumName = data.ReadSerializedString();
                                if (enumName is not null)
                                    associated = Qualify(ns, enumName);
                            }
                        }
                    }
                    arguments[position - 1] = associated is not null && enums.ContainsKey(associated)
                        ? new object?[] { nameAtPosition, parameterType.Display, associated }
                        : new object?[] { nameAtPosition, parameterType.Display };
                }
                var convention = (import.Attributes & MethodImportAttributes.CallingConventionMask) switch
                {
                    MethodImportAttributes.CallingConventionCDecl => "cdecl",
                    MethodImportAttributes.CallingConventionStdCall => "stdcall",
                    MethodImportAttributes.CallingConventionThisCall => "thiscall",
                    MethodImportAttributes.CallingConventionFastCall => "fastcall",
                    _ => "winapi",
                };
                string key = library + "\t" + name;
                if (!imports.TryGetValue(key, out var variants))
                    imports.Add(key, variants = new List<object?[]>());
                variants.Add(new object?[] {
                    arch, MetadataTokens.GetToken(handle), convention, signature.ReturnType.Display,
                    arguments, signature.Header.CallingConvention == SignatureCallingConvention.VarArgs
                });
            }
        }
        return imports;
    }

    static bool SafeKey(string key) => key.All(c => c >= '!' && c <= '~');

    static SortedDictionary<string, List<object[]>> ReadEnums(MetadataReader reader, TypeNames provider)
    {
        var result = new SortedDictionary<string, List<object[]>>(StringComparer.Ordinal);
        foreach (var handle in reader.TypeDefinitions)
        {
            var type = reader.GetTypeDefinition(handle);
            if (type.BaseType.Kind != HandleKind.TypeReference ||
                TypeNames.ReferenceKey(reader, (TypeReferenceHandle)type.BaseType) != "System.Enum")
                continue;
            int arch = Architecture(reader, type.GetCustomAttributes());
            if (arch == 0)
                continue;
            var fields = type.GetFields().Select(reader.GetFieldDefinition).ToArray();
            var underlying = fields.Single(field => reader.GetString(field.Name) == "value__").DecodeSignature(provider, null);
            int width = underlying.Width;
            if (width == 0)
                continue;
            var members = fields.Where(field => !field.GetDefaultValue().IsNil).Select(field =>
            {
                var constant = reader.GetConstant(field.GetDefaultValue());
                var data = reader.GetBlobBytes(constant.Value);
                ulong bits = data.Length switch
                {
                    1 => data[0],
                    2 => BinaryPrimitives.ReadUInt16LittleEndian(data),
                    4 => BinaryPrimitives.ReadUInt32LittleEndian(data),
                    8 => BinaryPrimitives.ReadUInt64LittleEndian(data),
                    _ => throw new InvalidDataException("Unexpected enum constant width."),
                };
                return new object[] { reader.GetString(field.Name), bits };
            }).ToArray();
            var key = Qualify(reader.GetString(type.Namespace), reader.GetString(type.Name));
            bool flags = FindAttribute(reader, type.GetCustomAttributes(), "System", "FlagsAttribute") is not null;
            if (!result.TryGetValue(key, out var variants))
                result.Add(key, variants = new List<object[]>());
            variants.Add(new object[] { arch, width, flags, members });
        }
        return result;
    }

    static int Architecture(MetadataReader reader, CustomAttributeHandleCollection attributes)
    {
        var attribute = FindAttribute(reader, attributes, AttributeNamespace, "SupportedArchitectureAttribute");
        if (attribute is not { } supported)
            return X86AndX64;
        var data = reader.GetBlobReader(supported.Value);
        RequireProlog(ref data);
        return data.ReadInt32() & X86AndX64;
    }

    static void RequireProlog(ref BlobReader data)
    {
        if (data.ReadUInt16() != 1)
            throw new InvalidDataException("Invalid custom attribute prolog.");
    }

    static CustomAttribute? FindAttribute(
        MetadataReader reader, CustomAttributeHandleCollection attributes, string ns, string name)
    {
        var key = Qualify(ns, name);
        foreach (var handle in attributes)
        {
            var attribute = reader.GetCustomAttribute(handle);
            var constructor = attribute.Constructor;
            string? owner = constructor.Kind switch
            {
                HandleKind.MemberReference => TypeNames.Key(reader,
                    reader.GetMemberReference((MemberReferenceHandle)constructor).Parent),
                HandleKind.MethodDefinition => TypeNames.DefinitionKey(reader,
                    reader.GetMethodDefinition((MethodDefinitionHandle)constructor).GetDeclaringType()),
                _ => null,
            };
            if (StringComparer.Ordinal.Equals(key, owner))
                return attribute;
        }
        return null;
    }

    internal static string Qualify(string ns, string name) => ns.Length == 0 ? name : ns + "." + name;
}

readonly record struct TypeName(string Display, string? Key = null, int Width = 0);

sealed class TypeNames : ISignatureTypeProvider<TypeName, object?>
{
    public TypeName GetPrimitiveType(PrimitiveTypeCode type) => type switch
    {
        PrimitiveTypeCode.Void => new("void"),
        PrimitiveTypeCode.Boolean => new("bool", Width: 8),
        PrimitiveTypeCode.Char => new("char16_t", Width: 16),
        PrimitiveTypeCode.SByte => new("int8_t", Width: 8),
        PrimitiveTypeCode.Byte => new("uint8_t", Width: 8),
        PrimitiveTypeCode.Int16 => new("int16_t", Width: 16),
        PrimitiveTypeCode.UInt16 => new("uint16_t", Width: 16),
        PrimitiveTypeCode.Int32 => new("int32_t", Width: 32),
        PrimitiveTypeCode.UInt32 => new("uint32_t", Width: 32),
        PrimitiveTypeCode.Int64 => new("int64_t", Width: 64),
        PrimitiveTypeCode.UInt64 => new("uint64_t", Width: 64),
        PrimitiveTypeCode.IntPtr => new("intptr_t"),
        PrimitiveTypeCode.UIntPtr => new("uintptr_t"),
        PrimitiveTypeCode.Single => new("float"),
        PrimitiveTypeCode.Double => new("double"),
        _ => new(type.ToString()),
    };

    public TypeName GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte rawTypeKind)
    {
        var type = reader.GetTypeDefinition(handle);
        return new(reader.GetString(type.Name), DefinitionKey(reader, handle));
    }

    public TypeName GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte rawTypeKind)
    {
        var type = reader.GetTypeReference(handle);
        return new(reader.GetString(type.Name), ReferenceKey(reader, handle));
    }

    internal static string? Key(MetadataReader reader, EntityHandle handle) => handle.Kind switch
    {
        HandleKind.TypeDefinition => DefinitionKey(reader, (TypeDefinitionHandle)handle),
        HandleKind.TypeReference => ReferenceKey(reader, (TypeReferenceHandle)handle),
        _ => null,
    };

    internal static string DefinitionKey(MetadataReader reader, TypeDefinitionHandle handle)
    {
        var type = reader.GetTypeDefinition(handle);
        return Win32Catalog.Qualify(reader.GetString(type.Namespace), reader.GetString(type.Name));
    }

    internal static string ReferenceKey(MetadataReader reader, TypeReferenceHandle handle)
    {
        var type = reader.GetTypeReference(handle);
        return Win32Catalog.Qualify(reader.GetString(type.Namespace), reader.GetString(type.Name));
    }

    public TypeName GetTypeFromSpecification(MetadataReader reader, object? context, TypeSpecificationHandle handle, byte rawTypeKind) =>
        reader.GetTypeSpecification(handle).DecodeSignature(this, context);
    public TypeName GetPointerType(TypeName type) => new(type.Display + "*");
    public TypeName GetByReferenceType(TypeName type) => new(type.Display + "&");
    public TypeName GetSZArrayType(TypeName type) => new(type.Display + "[]");
    public TypeName GetArrayType(TypeName type, ArrayShape shape) => new(type.Display + "[" + new string(',', Math.Max(0, shape.Rank - 1)) + "]");
    public TypeName GetGenericInstantiation(TypeName type, ImmutableArray<TypeName> arguments) =>
        new(type.Display + "<" + string.Join(", ", arguments.Select(argument => argument.Display)) + ">");
    public TypeName GetGenericMethodParameter(object? context, int index) => new("!!" + index.ToString(CultureInfo.InvariantCulture));
    public TypeName GetGenericTypeParameter(object? context, int index) => new("!" + index.ToString(CultureInfo.InvariantCulture));
    public TypeName GetFunctionPointerType(MethodSignature<TypeName> signature) =>
        new(signature.ReturnType.Display + " (*)(" + string.Join(", ", signature.ParameterTypes.Select(type => type.Display)) + ")");
    public TypeName GetModifiedType(TypeName modifier, TypeName unmodified, bool isRequired) => unmodified;
    public TypeName GetPinnedType(TypeName type) => type;
}

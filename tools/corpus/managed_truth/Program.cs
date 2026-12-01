using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Linq;
using System.Reflection.Metadata;
using System.Reflection.Metadata.Ecma335;
using System.Reflection.PortableExecutable;
using System.Text.Json;

if (args.Length != 1)
    throw new ArgumentException("Pass one managed PE to inspect.");

using var stream = File.OpenRead(args[0]);
using var pe = new PEReader(stream);
var metadata = pe.GetMetadataReader();
var provider = new IlTypes();
var rows = new List<SignatureRow>();

foreach (var handle in metadata.MethodDefinitions)
{
    var signature = metadata.GetMethodDefinition(handle).DecodeSignature(provider, null);
    rows.Add(MethodRow("method", MetadataTokens.GetToken(handle), signature));
}

foreach (var handle in metadata.MemberReferences)
{
    var member = metadata.GetMemberReference(handle);
    int token = MetadataTokens.GetToken(handle);
    rows.Add(member.GetKind() == MemberReferenceKind.Field
        ? new SignatureRow("member_field", token, [member.DecodeFieldSignature(provider, null)])
        : MethodRow("member_method", token, member.DecodeMethodSignature(provider, null)));
}

int signatures = metadata.GetTableRowCount(TableIndex.StandAloneSig);
for (int rid = 1; rid <= signatures; rid++)
{
    var handle = MetadataTokens.StandaloneSignatureHandle(rid);
    var signature = metadata.GetStandaloneSignature(handle);
    int token = MetadataTokens.GetToken(handle);
    rows.Add(signature.GetKind() == StandaloneSignatureKind.LocalVariables
        ? new SignatureRow("locals", token, [.. signature.DecodeLocalSignature(provider, null)])
        : MethodRow("callsite", token, signature.DecodeMethodSignature(provider, null)));
}

Console.WriteLine(JsonSerializer.Serialize(new { signatures = rows }));

static SignatureRow MethodRow(string kind, int token, MethodSignature<string> sig) =>
    new(kind, token, [sig.ReturnType, .. sig.ParameterTypes], sig.Header.RawValue,
        sig.GenericParameterCount, sig.RequiredParameterCount);

record SignatureRow(string Kind, int Token, string[] Types, int? Header = null,
    int? GenericArity = null, int? FixedParameters = null);

sealed class IlTypes : ISignatureTypeProvider<string, object?>
{
    public string GetPrimitiveType(PrimitiveTypeCode code) => code switch
    {
        PrimitiveTypeCode.Void => "void",
        PrimitiveTypeCode.Boolean => "bool",
        PrimitiveTypeCode.Char => "char",
        PrimitiveTypeCode.SByte => "int8",
        PrimitiveTypeCode.Byte => "unsigned int8",
        PrimitiveTypeCode.Int16 => "int16",
        PrimitiveTypeCode.UInt16 => "unsigned int16",
        PrimitiveTypeCode.Int32 => "int32",
        PrimitiveTypeCode.UInt32 => "unsigned int32",
        PrimitiveTypeCode.Int64 => "int64",
        PrimitiveTypeCode.UInt64 => "unsigned int64",
        PrimitiveTypeCode.Single => "float32",
        PrimitiveTypeCode.Double => "float64",
        PrimitiveTypeCode.String => "string",
        PrimitiveTypeCode.IntPtr => "native int",
        PrimitiveTypeCode.UIntPtr => "native unsigned int",
        PrimitiveTypeCode.Object => "object",
        PrimitiveTypeCode.TypedReference => "typedref",
        _ => throw new BadImageFormatException($"Unsupported primitive {code}"),
    };

    public string GetArrayType(string element, ArrayShape shape)
    {
        string Dimension(int index)
        {
            int? lower = index < shape.LowerBounds.Length ? shape.LowerBounds[index] : null;
            if (index < shape.Sizes.Length)
            {
                long start = lower ?? 0;
                return $"{start}...{start + shape.Sizes[index] - 1}";
            }
            return lower.HasValue ? $"{lower}..." : shape.Rank == 1 ? "..." : "";
        }

        return element + "[" + string.Join(",", Enumerable.Range(0, shape.Rank).Select(Dimension)) + "]";
    }

    public string GetByReferenceType(string element) => element + "&";
    public string GetPointerType(string element) => element + "*";
    public string GetSZArrayType(string element) => element + "[]";
    public string GetPinnedType(string element) => element + " pinned";
    public string GetGenericMethodParameter(object? context, int index) => $"!!{index}";
    public string GetGenericTypeParameter(object? context, int index) => $"!{index}";
    public string GetGenericInstantiation(string type, ImmutableArray<string> arguments) =>
        $"{type}<{string.Join(", ", arguments)}>";

    public string GetModifiedType(string modifier, string part, bool required) =>
        part + (required ? " modreq(" : " modopt(") + modifier + ")";

    public string GetFunctionPointerType(MethodSignature<string> signature)
    {
        var flags = new List<string>();
        if (signature.Header.IsInstance)
            flags.Add("instance");
        if (signature.Header.HasExplicitThis)
            flags.Add("explicit");
        string convention = ((byte)signature.Header.CallingConvention) switch
        {
            0 => "",
            1 => "unmanaged cdecl",
            2 => "unmanaged stdcall",
            3 => "unmanaged thiscall",
            4 => "unmanaged fastcall",
            5 => "vararg",
            9 => "unmanaged",
            11 => "unmanaged vararg",
            _ => throw new BadImageFormatException("Unexpected calling convention"),
        };
        if (convention.Length != 0)
            flags.Add(convention);
        var parameters = signature.ParameterTypes.ToList();
        if (signature.RequiredParameterCount < parameters.Count)
            parameters.Insert(signature.RequiredParameterCount, "...");
        flags.Add(signature.ReturnType);
        return $"method {string.Join(' ', flags)} *({string.Join(", ", parameters)})";
    }

    public string GetTypeFromDefinition(MetadataReader reader, TypeDefinitionHandle handle, byte kind)
    {
        var parts = new Stack<string>();
        for (int depth = 0; depth < 32; depth++)
        {
            var definition = reader.GetTypeDefinition(handle);
            parts.Push(reader.GetString(definition.Name));
            handle = definition.GetDeclaringType();
            if (handle.IsNil)
                return Qualify(reader.GetString(definition.Namespace), parts, kind);
        }
        throw new BadImageFormatException("Type definition nesting exceeded the naming limit");
    }

    public string GetTypeFromReference(MetadataReader reader, TypeReferenceHandle handle, byte kind)
    {
        var parts = new Stack<string>();
        for (int depth = 0; depth < 32; depth++)
        {
            var reference = reader.GetTypeReference(handle);
            parts.Push(reader.GetString(reference.Name));
            if (reference.ResolutionScope.Kind != HandleKind.TypeReference)
                return Qualify(reader.GetString(reference.Namespace), parts, kind);
            handle = (TypeReferenceHandle)reference.ResolutionScope;
        }
        throw new BadImageFormatException("Type reference nesting exceeded the naming limit");
    }

    public string GetTypeFromSpecification(MetadataReader reader, object? context,
        TypeSpecificationHandle handle, byte kind) => Prefix(kind) + $"type_{MetadataTokens.GetToken(handle):x8}";

    private static string Qualify(string ns, Stack<string> parts, byte kind) =>
        Prefix(kind) + (ns.Length == 0 ? "" : ns + ".") + string.Join('/', parts);

    private static string Prefix(byte kind) => kind switch
    {
        0x11 => "valuetype ",
        0x12 => "class ",
        _ => "",
    };
}

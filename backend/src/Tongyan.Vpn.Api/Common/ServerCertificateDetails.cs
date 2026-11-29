using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Tongyan.Vpn.Shared.Models;

namespace Tongyan.Vpn.Api.Common;

internal static class ServerCertificateDetails
{
    internal static ServerCertificateInfo Read(X509Certificate2 leaf) => new(
        ReadName(leaf.SubjectName), ReadName(leaf.IssuerName),
        leaf.NotBefore.ToUniversalTime(), leaf.NotAfter.ToUniversalTime(),
        Convert.ToHexStringLower(leaf.GetCertHash(HashAlgorithmName.SHA256)),
        Convert.ToHexStringLower(SHA256.HashData(leaf.PublicKey.ExportSubjectPublicKeyInfo())));

    private static CertificateName ReadName(X500DistinguishedName name)
    {
        List<string> commonNames = [], organizations = [], organizationalUnits = [];
        var sequence = new AsnReader(name.RawData, AsnEncodingRules.DER).ReadSequence();
        // 一个 RDN 可包含多个属性，同一属性也可重复。按证书中的顺序读取，保留名称里的逗号等字符。
        while (sequence.HasData)
        {
            var rdn = sequence.ReadSetOf(skipSortOrderValidation: true);
            while (rdn.HasData)
            {
                var attribute = rdn.ReadSequence();
                var values = attribute.ReadObjectIdentifier() switch
                {
                    "2.5.4.3" => commonNames,
                    "2.5.4.10" => organizations,
                    "2.5.4.11" => organizationalUnits,
                    _ => null
                };
                values?.Add(ReadValue(attribute));
            }
        }
        return new(commonNames, organizations, organizationalUnits);
    }

    private static string ReadValue(AsnReader attribute)
    {
        var tag = attribute.PeekTag();
        if (tag.TagClass == TagClass.Universal)
        {
            var type = (UniversalTagNumber)tag.TagValue;
            if (type == UniversalTagNumber.UniversalString)
                return new UTF32Encoding(bigEndian: true, byteOrderMark: false).GetString(attribute.PeekContentBytes().Span);
            if (type is UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or UniversalTagNumber.T61String
                or UniversalTagNumber.BMPString or UniversalTagNumber.IA5String or UniversalTagNumber.NumericString or UniversalTagNumber.VisibleString)
            {
                try { return attribute.ReadCharacterString(type); }
                catch (AsnContentException) { }
            }
        }
        // 无法作为文本解码的非标准属性仍然存在，按 X.500 名称的十六进制形式呈现。
        return "#" + Convert.ToHexString(attribute.PeekEncodedValue().Span);
    }
}

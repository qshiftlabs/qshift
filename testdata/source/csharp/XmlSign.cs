using System.Security.Cryptography.Xml;

class XmlSign
{
    void Old(SignedXml s) { s.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA1Url; }
    void Now(SignedXml s) { s.SignedInfo.SignatureMethod = SignedXml.XmlDsigRSASHA256Url; }
    void Digest(Reference r) { r.DigestMethod = SignedXml.XmlDsigSHA384Url; }
}

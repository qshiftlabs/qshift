import javax.xml.crypto.dsig.SignatureMethod;
import org.apache.xml.security.signature.XMLSignature;

class XmlSign {
    String a = SignatureMethod.RSA_SHA1;
    String b = SignatureMethod.ECDSA_SHA384;
    String c = XMLSignature.ALGO_ID_SIGNATURE_RSA;
    String d = XMLSignature.ALGO_ID_SIGNATURE_RSA_SHA512;
    String e = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
}

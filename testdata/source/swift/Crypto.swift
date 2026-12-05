import CryptoKit
import Foundation
import Security
import CommonCrypto

// Insecure.MD5.hash(data: d) in a comment is not a finding
func demo(data: Data) throws {
    let signing = P256.Signing.PrivateKey()
    let agree = Curve25519.KeyAgreement.PrivateKey()
    let digest = Insecure.SHA1.hash(data: data)
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                                kSecAttrKeySizeInBits as String: 2048]
    var md = [UInt8](repeating: 0, count: 16)
    CC_MD5(data.withUnsafeBytes { $0.baseAddress }, CC_LONG(data.count), &md)
    let alg = CCAlgorithm(kCCAlgorithm3DES)
    let config = URLSessionConfiguration.default
    config.tlsMinimumSupportedProtocolVersion = .TLSv10
    config.tlsMaximumSupportedProtocolVersion = .TLSv12
    config.tlsMinimumSupportedProtocolVersion = .TLSv12
    let kem = try MLKEM1024.PrivateKey()
    let hybrid = try XWingMLKEM768X25519.PrivateKey()
    let sig = try MLDSA65.PrivateKey()
}

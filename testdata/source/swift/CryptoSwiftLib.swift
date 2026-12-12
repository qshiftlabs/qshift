// A crypto library's own classes: its files never import the library itself.
import Foundation

public final class RSA: DERCodable {
  public let n: Array<UInt8>
}

public final class MD5: DigestType {
}

public final class Rabbit: BlockCipher {
}

public final class SHA2: DigestType {
}

final class RSAWrapper: NSObject {
}

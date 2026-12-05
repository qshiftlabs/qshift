require "openssl"
require "digest"
require "jwt"

# OpenSSL::PKey::RSA.new(1024) in a comment is not a finding
def demo(payload, key, data, password)
  rsa = OpenSSL::PKey::RSA.new(2048)
  ec = OpenSSL::PKey::EC.generate("prime256v1")
  ed = OpenSSL::PKey.generate_key("ED25519")
  c = OpenSSL::Cipher.new("des-ede3-cbc")
  etag = Digest::MD5.hexdigest(data)
  pw = Digest::SHA1.hexdigest(password)
  ctx = OpenSSL::SSL::SSLContext.new
  ctx.min_version = OpenSSL::SSL::TLS1_1_VERSION
  ctx.max_version = :TLS1_2
  ctx.groups = "X25519:P-256"
  ctx.min_version = OpenSSL::SSL::TLS1_2_VERSION
  kem = OpenSSL::PKey.generate_key("ML-KEM-1024")
  sig = OpenSSL::PKey.generate_key("ML-DSA-65")
  box = RbNaCl::PrivateKey.generate
  token = JWT.encode(payload, key, "RS256")
  conn = Faraday.new(url, ssl: { min_version: :TLS1 })
end

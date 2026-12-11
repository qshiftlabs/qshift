import 'dart:convert';
import 'dart:math';
import 'package:crypto/crypto.dart';
import 'package:pointycastle/export.dart';

String etag(List<int> body) => md5.convert(body).toString();
String storeLogin(String password) => sha1.convert(utf8.encode(password)).toString();

AsymmetricKeyPair newRsaKey(SecureRandom rnd) {
  final gen = RSAKeyGenerator()..init(ParametersWithRandom(RSAKeyGeneratorParameters(BigInt.from(65537), 2048, 64), rnd));
  return gen.generateKeyPair();
}

final ecParams = ECDomainParameters('prime256v1');
final legacy = DESedeEngine();
final sessionToken = List<int>.generate(32, (_) => Random().nextInt(256));
final fine = sha256.convert(utf8.encode('x'));
// final old = md5.convert(data);
final checksum = md5.convert(utf8.encode('a')); // qshift:ignore dart-weak-hash cache key

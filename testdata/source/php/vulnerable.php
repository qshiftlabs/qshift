<?php
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use Firebase\JWT\JWT;

// md5($password) in a comment is not a finding
function demo($payload, $key, $data)
{
    $rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]);
    $ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA1);
    $c = openssl_encrypt($data, 'des-ede3-cbc', $key);
    $h = md5($data);
    $s = hash('sha1', $data);
    $ok = $cache->md5($data);
    $pw = md5($password);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
    curl_setopt($ch, CURLOPT_SSLVERSION, CURL_SSLVERSION_MAX_TLSv1_2);
    $k = RSA::createKey(3072);
    $e = EC::createKey('Ed25519');
    $kp = sodium_crypto_box_keypair();
    $jwt = JWT::encode($payload, $key, 'RS256');
    $tls = STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT;
}

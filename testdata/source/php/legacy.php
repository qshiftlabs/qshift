<?php
$c = mcrypt_encrypt(MCRYPT_RIJNDAEL_128, $key, $data, MCRYPT_MODE_CBC, $iv);
$d = openssl_decrypt($c, 'aes-256-gcm', $key, 0, $iv, $tag);

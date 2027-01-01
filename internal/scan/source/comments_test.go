package source

import (
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

// a line that only looks like the start of a comment must not hide the rest of the file
func TestCommentStartsInText(t *testing.T) {
	weak := map[string][2]string{
		"a.js":    {"const crypto = require('crypto');", "crypto.createHash('md5').update(x);"},
		"a.ts":    {"import crypto from 'crypto';", "crypto.createHash('md5').update(x);"},
		"a.go":    {"import \"crypto/md5\"", "var h = md5.New()"},
		"A.java":  {"import java.security.MessageDigest;", "MessageDigest m = MessageDigest.getInstance(\"MD5\");"},
		"a.kt":    {"import java.security.MessageDigest", "val m = MessageDigest.getInstance(\"MD5\")"},
		"a.cs":    {"using System.Security.Cryptography;", "var m = MD5.Create();"},
		"a.c":     {"#include <openssl/md5.h>", "MD5_Init(&c);"},
		"a.rs":    {"use md5::Md5;", "let h = Md5::new();"},
		"a.swift": {"import CryptoKit", "let h = Insecure.MD5.hash(data: x)"},
		"a.dart":  {"import 'package:crypto/crypto.dart';", "var h = md5.convert(x);"},
		"a.php":   {"<?php", "$h = md5($password);"},
		"a.sol":   {"pragma solidity ^0.8.0;", "address a = ecrecover(h, v, r, s);"},
		"a.tf":    {"resource \"tls_private_key\" \"a\" {", "  algorithm = \"RSA\""},
	}
	set := builtinSet(t)
	for _, line := range []string{
		`f('/api/*', 1)`, `f("/api/*", 1)`, "f(`/api/*`, 1)", `f("it's", '/a/*')`, `f("a\"b/*")`, `a = 1; /* x */ b = 2`, `u = 'http://a/*'`,
		`['src/**/*.js', 'b/*']`, `a = 1 // see src/*`, `f("don't") /* ok */`, "/* a\n b */", "/* a */", `/* a */ b = 1`, "/*\n * 'quoted /* again\n */",
		`// it's in src/* and "there`, "x = 1 /* a\n b */ y = 2",
	} {
		for name, w := range weak {
			//a real comment follows further down, as in most files
			body := w[0] + "\n" + line + "\n" + w[1] + "\n/* end */\n"
			lang := LanguageOf(name)
			n := strings.Count(line, "\n") + 3
			var got []int
			for _, f := range ScanFile(name, lang, []byte(body), set.ForLanguage(lang)) {
				got = append(got, f.Location.Line)
			}
			if !slices.Contains(got, n) {
				t.Errorf("%s after %q: found lines %v, want %d", name, line, got, n)
			}
		}
	}
}

func TestBlockComments(t *testing.T) {
	for _, c := range []struct{ lang, text, want string }{
		//c: comment, -: code
		{"go", "a\n/* b\nc\n*/\nd", "-ccc-"},
		{"go", "/* a */ b\n/* c */\n/* d */ //e", "-cc"},
		{"go", "/* a\nb */ c\nd", "c--"},
		{"go", "a /* b\nc\nd */\ne", "-cc-"},
		{"go", "a /* never closed\nb\nc", "---"},
		{"go", "x := `\n/* in a string\n`\ny /* z */", "----"},
		{"javascript", "x = /[/*]+/.test(y)\nb\n/* c */", "--c"},
		{"javascript", "x = a / b /* c\nd */\ne", "-c-"},
		{"javascript", "s = `a\n b/*\n`; /* c\nd */\ne", "---c-"},
		{"javascript", "r = s.replace(/'/g, x)\n/* c\nd */\ne", "-cc-"},
		{"csharp", "p = @\"c:\\\"; /* a\nb */\nc", "-c-"},
		{"java", "s = \"\"\"\n a/*\n\"\"\";\n/* c */\nd", "---c-"},
		{"rust", "fn f<'a>(x: &'a str) /* a\nb */\nc", "-c-"},
		{"rust", "fn f<'a>(x: &'a str) { g('\"'); }\n/* b */\n// \"", "-cc"},
		{"rust", "let q = '\\''; let d = '\"';\n/* b */\n// \"", "-cc"},
		{"rust", "let s = \"a\n/* b\n\";\n/* c */", "---c"},
		{"php", "f(\n\"SELECT a\nWHERE id = \" . $x);\n/* b */\n$y = \"c\";", "---c-"},
		{"csharp", "s = @\"\"\"a\"\" b\n/* c\";\n/* d */\ne", "--c-"},
		{"c", "auto s = R\"(a\n#endif)\";\n/* b */\nc;", "--c-"},
		{"php", "$a = 1; # see /*\nb\n/* c */", "--c"},
		{"c", "#include <a.h> /* a\nb */\nc", "cc-"},
		{"terraform", "a = \"b/*\"\nb\n/* c */", "--c"},
	} {
		got := ""
		for _, b := range commentLines(c.lang, strings.Split(c.text, "\n")) {
			if b {
				got += "c"
			} else {
				got += "-"
			}
		}
		if got != c.want {
			t.Errorf("%s %q: %s, want %s", c.lang, c.text, got, c.want)
		}
	}
}

// Windows tools write UTF-16, sometimes without a mark
func TestUTF16WithoutMark(t *testing.T) {
	text := "using System.Security.Cryptography;\r\nvar m = MD5.Create();\r\n"
	units := utf16.Encode([]rune(text))
	little, big := []byte{}, []byte{}
	for _, u := range units {
		little = append(little, byte(u), byte(u>>8))
		big = append(big, byte(u>>8), byte(u))
	}
	for _, b := range [][]byte{little, big} {
		if got := string(Decode(b)); got != text {
			t.Errorf("got %q", got)
		}
	}
	for _, b := range [][]byte{[]byte(text), {0, 1, 0, 2, 0, 3}, []byte("\x00\x01\x02\x00\x00\x03\x04\x00\x05\x06\x07\x08\x00\x00\x00\x01\x01")} {
		if string(Decode(b)) != string(b) {
			t.Errorf("changed %q", b)
		}
	}
}

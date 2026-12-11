-module(vulnerable).
-export([demo/2]).

%% crypto:hash(md5, X) in a comment is not a finding
demo(Data, Key) ->
    Etag = crypto:hash(md5, Data),
    Rev = erlang:md5(Data),
    Fp = crypto:hash(sha, Data),
    Ok = crypto:hash(sha384, Data),
    Rsa = public_key:generate_key({rsa, 2048, 65537}),
    Ec = public_key:generate_key({namedCurve, secp256r1}),
    Sig = crypto:sign(eddsa, none, Data, [Key, ed25519]),
    Dh = crypto:generate_key(dh, [17, 2]),
    Enc = crypto:crypto_one_time(des_ede3_cbc, Key, <<0:64>>, Data, true),
    Old = [{versions, ['tlsv1.1', 'tlsv1.2']}],
    Cap = [{versions, ['tlsv1.2']}],
    Good = [{versions, ['tlsv1.3', 'tlsv1.2']}],
    Groups = [{supported_groups, [x25519, secp256r1]}],
    {Pub, _} = crypto:generate_key(mlkem1024, []),
    Token = integer_to_binary(rand:uniform(1000000)),
    Rev2 = erlang:md5(Data), % qshift:ignore erlang-weak-hash revision id only
    {Etag, Rev, Fp, Ok, Rsa, Ec, Sig, Dh, Enc, Old, Cap, Good, Groups, Pub, Token, Rev2}.

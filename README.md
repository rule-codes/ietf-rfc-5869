# ietf-rfc-5869

Use this package to derive keys with HKDF, the HMAC-based extract-and-expand key derivation function of RFC 5869. Make an `IETF.RFC.`5869`.HKDF` with a hash of `IETF.RFC.`2104`.Hash` (SHA-1, SHA-256, SHA-384, SHA-512 or one of your own). Call `extract(salt:keyingMaterial:)` for a pseudorandom key and `expand(_:info:length:)` for output keying material, or `key(salt:keyingMaterial:info:length:)` for both steps.

## Laws

- Results match the seven test cases of RFC 5869 appendix A, for SHA-256 and SHA-1.
- An empty salt gives the same pseudorandom key as a salt of hash-length zero bytes, the default of RFC 5869 section 2.2.
- `expand(_:info:length:)` gives at most `maximumLength` bytes, 255 times the hash's output length; a longer length is a precondition failure. A shorter length gives a prefix of a longer one.
- The work done depends only on the lengths of the inputs and the length asked for, never on the values of the key material, so its running time is constant over secret inputs as long as the hash's is.

# Native finite-field DH

The provider implements DH key generation, component import/export and raw key
agreement using Windows CNG. The accepted explicit domains are the standard
generator-2 MODP groups IETF_1024 (legacy), IETF_1536 (legacy), IETF_2048 and
IETF_4096. An optional subgroup order must match (p-1)/2. Other groups are
rejected rather than substituted. Prefer at least 2048 bits for new protocols.
The public peer value must be in the prime-order subgroup; public validation
uses QCA integer arithmetic, never private exponentiation.

Private component buffers and raw secrets use SecureArray. Native key and secret
handles are destroyed by their owners. Native key memory protection depends on
Windows. Imported private exponents are checked for exact round trip and
correspondence to the supplied public value. Raw CNG output is converted from
little-endian to the unpadded big-endian QCA DH representation.

Raw secret extraction is not available on older Windows versions. DH is offered
on Windows 8.1 and later; native failures return null keys or empty secrets.
PEM/DER serialization is not advertised for DH. No external crypto provider
is required. Native interoperation and accepted exponent ranges are subject to
Windows implementation limits.

References: RFC 2409, RFC 3526, Microsoft Learn BCRYPT_DH_KEY_BLOB,
BCryptGenerateKeyPair, BCryptImportKeyPair and BCryptDeriveKey.

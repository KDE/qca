# Android JCA provider

Provider name: `qca-android`.

Select explicitly with `-DBUILD_PLUGINS=android`. The provider uses the
Android Java cryptography APIs through JNI, requires no Java companion
library, Qt Network or separately deployed OpenSSL library, and does not
change the default CMake provider selection. Android release SDKs also
include this provider alongside OpenSSL and Cyrus SASL. OpenSSL retains
precedence over JCA unless the application explicitly changes provider
priorities or selects a provider by name.

The initial capabilities are SecureRandom, MD5/SHA-1/SHA-2 digests,
HMAC over cloneable native digests (RFC 2104), AES-128/192/256 in CBC (with or without PKCS#7 padding), CTR and GCM,
HKDF over SHA-2, PBKDF2 over SHA-1/SHA-2, and portable Argon2id.
HKDF and PBKDF2 use the private shared HMAC-based implementation; PBKDF2
preserves arbitrary binary passwords without conversion to Java characters.
PBKDF2 crosses JNI for each PRF evaluation; high iteration counts can be
slower than dedicated native implementations. Argon2id reuses QCA's existing
portable implementation. No OpenSSL dependency is added.
Only algorithms whose native initialization and required cloning or
encryption/decryption operations succeed are advertised. SHA-224 and
AES-192 support may vary by device. MD5 and SHA-1 are legacy algorithms.

CBC and CTR require a 16-byte IV. Native JCA Cipher contexts process
data incrementally, with JNI transfers capped at 64 KiB. Cloning stores
only a CBC chaining block (and at most one pending block), or a CTR
counter and byte offset; no message replay is needed. Native PKCS5Padding
for AES implements PKCS#7 padding at finalization. CBC and CTR provide
confidentiality only, not authentication; callers must use an appropriate
authenticated construction and avoid reusing IVs/counters with the same
key. The caller must also avoid unsafe reuse of encryption state across
clones. A padding error does not authenticate earlier CBC output.

GCM accepts native-supported nonempty IVs and 12–16-byte tags. Both
directions buffer at most 16 MiB per message in copy-on-write SecureArray
storage and emit output at finalization. In particular, decryption never
returns plaintext before authentication. This initial implementation is
not intended for arbitrarily large streaming messages. Callers must
never reuse a GCM nonce with the same key, including across cloned contexts.

JNI class references and method IDs are resolved once per provider instance.
Digest contexts reuse their cleared Java scratch array across updates and
reset the digest after finalization; random contexts keep a SecureRandom
instance. JNIEnv remains thread-local.

Native input/output buffers use QCA SecureArray where sensitive; JNI byte
arrays owned by the bridge are overwritten before releasing references.
The VM and JCA implementation may retain internal copies or move objects;
their memory is not covered by QCA's wiping or page-locking guarantees.
This provider does not use Android Keystore or promise hardware-backed keys.

TLS, DTLS, asymmetric keys, certificates and other cipher modes
are not yet implemented. They are not advertised. Android API/device
interoperability needs runtime verification, not merely cross-compilation.

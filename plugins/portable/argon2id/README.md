# Portable Argon2id primitive

This internal object target is consumed only by providers without a native
Argon2id implementation. It is not a QCA plugin, installed library, or public
API. Its objects become part of the consuming provider, including static builds.

The upstream source subset is from the Argon2 reference implementation,
[release 20190702](https://github.com/P-H-C/phc-winner-argon2/tree/62358ba2123abd17fccf2a108a301d4b52c01a7c).
QCA uses the upstream sources under the CC0-1.0 option of the dual
CC0-1.0 / Apache-2.0 license. The original license text and copyright
notices are retained in upstream/. The only upstream source change is suppressing MSVC DLL export annotations for this private build.
CMake prefixes the C symbols and uses hidden visibility where supported.

The portable reference path deliberately runs with one worker, retaining the
requested lane count. It avoids architecture-specific instructions, extra
runtime dependencies and application-global thread settings. The upstream
memory-clearing flag remains enabled and derived keys are written directly
into QCA SecureArray. The large working matrix is allocated by the reference
implementation (not page-locked); do not treat that as a secure allocator.

Native implementations take precedence. In particular, a modern OpenSSL
build whose active provider configuration does not expose Argon2id does not
silently bypass that configuration by using this implementation.

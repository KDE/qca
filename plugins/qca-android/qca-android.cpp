// SPDX-License-Identifier: LGPL-2.1-or-later
#include <QtCrypto>
#include <QtPlugin>
#include "../portable/hmac_kdf.h"
#include "../portable/argon2id/portable_argon2id.h"
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
#include <QJniEnvironment>
#else
#include <QAndroidJniEnvironment>
#endif
#include <algorithm>
#include <cstring>
#include <mutex>
#include <memory>

using namespace QCA;

namespace {

// Use only boot-class-path JCA classes. A Qt JNI environment attaches native
// threads; no Java companion library or application class loader is needed.
class Jni
{
public:
    Jni()
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
        : env(environment.jniEnv())
#else
        : env(environment)
#endif
    {
        if (env) {
            frame = env->PushLocalFrame(32) == JNI_OK;
            check();
            good = good && frame;
        } else {
            good = false;
        }
    }
    ~Jni()
    {
        if (frame)
            env->PopLocalFrame(nullptr);
    }
    bool check()
    {
        if (env && env->ExceptionCheck()) {
            env->ExceptionClear();
            good = false;
        }
        return good;
    }
    jclass find(const char *name)
    {
        auto value = good ? env->FindClass(name) : nullptr;
        return check() ? value : nullptr;
    }
    jmethodID method(jclass cls, const char *name, const char *signature)
    {
        auto value = good && cls ? env->GetMethodID(cls, name, signature) : nullptr;
        return check() ? value : nullptr;
    }
    jmethodID staticMethod(jclass cls, const char *name, const char *signature)
    {
        auto value = good && cls ? env->GetStaticMethodID(cls, name, signature) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    jobject create(jclass cls, jmethodID id, Args... args)
    {
        auto value = good && cls && id ? env->NewObject(cls, id, args...) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    jobject call(jobject object, jmethodID id, Args... args)
    {
        auto value = good && id && object ? env->CallObjectMethod(object, id, args...) : nullptr;
        return check() ? value : nullptr;
    }
    template<typename... Args>
    bool invoke(jobject object, jmethodID id, Args... args)
    {
        if (!good || !id || !object)
            return false;
        env->CallVoidMethod(object, id, args...);
        return check();
    }
    jobject instance(jclass cls, jmethodID id, const char *algorithm)
    {
        if (!good || !cls || !id)
            return nullptr;
        auto name = env->NewStringUTF(algorithm);
        if (!check() || !name)
            return nullptr;
        auto value = env->CallStaticObjectMethod(cls, id, name);
        return check() ? value : nullptr;
    }
    jobject retain(jobject object)
    {
        auto value = good && object ? env->NewGlobalRef(object) : nullptr;
        return check() ? value : nullptr;
    }

#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
    QJniEnvironment environment;
#else
    QAndroidJniEnvironment environment;
#endif
    JNIEnv *env;
    bool good = true;
private:
    bool frame = false;
};

// Keep class references alive for the lifetime of the provider's API table.
// Method IDs are VM-wide; JNIEnv is always obtained on the calling thread.
class JavaClass
{
public:
    JavaClass() = default;
    JavaClass(const JavaClass &) = delete;
    JavaClass &operator=(const JavaClass &) = delete;
    ~JavaClass()
    {
        if (value) {
            Jni j;
            if (j.env)
                j.env->DeleteGlobalRef(value);
        }
    }
    void resolve(Jni &j, const char *name)
    {
        value = static_cast<jclass>(j.retain(j.find(name)));
    }
    operator jclass() const { return value; }
private:
    jclass value = nullptr;
};

struct DigestApi {
    JavaClass cls;
    jmethodID instance = nullptr, clone = nullptr, update = nullptr, digest = nullptr, reset = nullptr;
    DigestApi()
    {
        Jni j;
        cls.resolve(j, "java/security/MessageDigest");
        instance = j.staticMethod(cls, "getInstance", "(Ljava/lang/String;)Ljava/security/MessageDigest;");
        clone = j.method(cls, "clone", "()Ljava/lang/Object;");
        update = j.method(cls, "update", "([BII)V");
        digest = j.method(cls, "digest", "()[B");
        reset = j.method(cls, "reset", "()V");
    }
    bool valid() const { return cls && instance && clone && update && digest && reset; }
};

struct RandomApi {
    JavaClass cls;
    jmethodID constructor = nullptr, nextBytes = nullptr;
    RandomApi()
    {
        Jni j;
        cls.resolve(j, "java/security/SecureRandom");
        constructor = j.method(cls, "<init>", "()V");
        nextBytes = j.method(cls, "nextBytes", "([B)V");
    }
    bool valid() const { return cls && constructor && nextBytes; }
};

struct GcmApi {
    JavaClass cipher, key, params;
    jmethodID instance = nullptr, init = nullptr, doFinal = nullptr;
    jmethodID keyConstructor = nullptr, paramsConstructor = nullptr;
    GcmApi()
    {
        Jni j;
        cipher.resolve(j, "javax/crypto/Cipher");
        key.resolve(j, "javax/crypto/spec/SecretKeySpec");
        params.resolve(j, "javax/crypto/spec/GCMParameterSpec");
        instance = j.staticMethod(cipher, "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;");
        init = j.method(cipher, "init", "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V");
        doFinal = j.method(cipher, "doFinal", "([B)[B");
        keyConstructor = j.method(key, "<init>", "([BLjava/lang/String;)V");
        paramsConstructor = j.method(params, "<init>", "(I[B)V");
    }
    bool valid() const { return cipher && key && params && instance && init && doFinal && keyConstructor && paramsConstructor; }
};

// Resolve each family independently so an unavailable optional cipher cannot
// prevent the digest or random providers from being advertised.
struct JcaApi {
    DigestApi digest;
    RandomApi random;
    GcmApi gcm;
};

// Erase the byte arrays owned by this bridge, including failed operations.
// Copies inside a Java provider or the VM are outside QCA's control.
class JavaBytes
{
public:
    JavaBytes(Jni &jni, int size)
        : j(jni), value(j.good && size >= 0 ? j.env->NewByteArray(size) : nullptr)
    {
        j.check();
    }
    JavaBytes(Jni &jni, jbyteArray array) : j(jni), value(array) {}
    ~JavaBytes()
    {
        if (!value)
            return;
        auto env = j.env;
        const jsize size = env->GetArrayLength(value);
        const jbyte zeros[4096] = {};
        for (jsize offset = 0; offset < size;) {
            const auto count = std::min<jsize>(size - offset, sizeof(zeros));
            env->SetByteArrayRegion(value, offset, count, zeros);
            if (env->ExceptionCheck()) {
                env->ExceptionClear();
                break;
            }
            offset += count;
        }
        env->DeleteLocalRef(value);
    }
    JavaBytes(const JavaBytes &) = delete;
    JavaBytes &operator=(const JavaBytes &) = delete;
    bool write(const char *data, int size, int offset = 0)
    {
        if (!j.good || !value)
            return false;
        if (size)
            j.env->SetByteArrayRegion(value, offset, size, reinterpret_cast<const jbyte *>(data));
        return j.check();
    }
    bool read(SecureArray &out, int size, int offset = 0)
    {
        if (!j.good || !value || !out.resize(size))
            return false;
        if (size)
            j.env->GetByteArrayRegion(value, offset, size, reinterpret_cast<jbyte *>(out.data()));
        if (!j.check()) {
            out.clear();
            return false;
        }
        return true;
    }
    int size() const
    {
        if (!j.good || !value)
            return -1;
        auto size = j.env->GetArrayLength(value);
        return j.check() ? size : -1;
    }
    Jni &j;
    jbyteArray value;
};

class Digest
{
public:
    explicit Digest(const DigestApi &api) : api(api) {}
    Digest(const Digest &other) : api(other.api)
    {
        if (other.state) {
            Jni j;
            state = j.retain(j.call(other.state, api.clone));
            algorithm = state ? other.algorithm : nullptr;
        }
    }
    Digest &operator=(const Digest &) = delete;
    ~Digest() { clear(); }
    void clear()
    {
        if (state || scratch) {
            Jni j;
            release(j);
        }
    }
    bool setup(const char *name)
    {
        if (!api.valid())
            return false;
        Jni j;
        if (state && algorithm && std::strcmp(algorithm, name) == 0) {
            if (j.invoke(state, api.reset))
                return true;
            release(j);
            return false;
        }
        release(j);
        state = j.retain(j.instance(api.cls, api.instance, name));
        algorithm = state ? name : nullptr;
        return state != nullptr;
    }
    bool update(const MemoryRegion &input)
    {
        if (!state)
            return false;
        if (input.isEmpty())
            return true;
        Jni j;
        const int required = std::min(65536, input.size());
        if (required > capacity) {
            const int nextCapacity = std::min(65536, std::max(required, 2 * qMax(64, capacity)));
            if (scratch && j.env)
                j.env->DeleteGlobalRef(scratch);
            scratch = nullptr;
            capacity = 0;
            auto bytes = j.good ? j.env->NewByteArray(nextCapacity) : nullptr;
            if (j.check())
                scratch = static_cast<jbyteArray>(j.retain(bytes));
            if (scratch)
                capacity = nextCapacity;
        }
        if (!scratch || !j.good) {
            release(j);
            return false;
        }
        int used = 0;
        for (int offset = 0; offset < input.size();) {
            const int size = std::min(capacity, input.size() - offset);
            // Mark the range before copying so even a failed JNI operation
            // cannot leave sensitive input in the reusable Java array.
            used = std::max(used, size);
            j.env->SetByteArrayRegion(scratch, 0, size,
                                      reinterpret_cast<const jbyte *>(input.constData() + offset));
            if (!j.check() || !j.invoke(state, api.update, scratch, jint(0), jint(size)))
                break;
            offset += size;
        }
        const bool ok = j.good;
        const jbyte zeros[4096] = {};
        for (int offset = 0; offset < used;) {
            const int count = std::min(used - offset, int(sizeof(zeros)));
            j.env->SetByteArrayRegion(scratch, offset, count, zeros);
            if (j.env->ExceptionCheck()) {
                j.env->ExceptionClear();
                j.good = false;
                break;
            }
            offset += count;
        }
        if (!ok || !j.good) {
            release(j);
            return false;
        }
        return true;
    }
    SecureArray final()
    {
        if (!state)
            return {};
        Jni j;
        JavaBytes bytes(j, static_cast<jbyteArray>(j.call(state, api.digest)));
        SecureArray out;
        const int size = bytes.size();
        if (size <= 0 || !bytes.read(out, size)) {
            out.clear();
            release(j);
        }
        // JCA digest() resets the digest. Keep the object and cleared scratch
        // for the next hash instead of resolving and constructing it again.
        return out;
    }
private:
    void release(Jni &j)
    {
        if (j.env) {
            if (state)
                j.env->DeleteGlobalRef(state);
            if (scratch)
                j.env->DeleteGlobalRef(scratch);
        }
        state = nullptr;
        scratch = nullptr;
        capacity = 0;
        algorithm = nullptr;
    }
    const DigestApi &api;
    jobject state = nullptr;
    jbyteArray scratch = nullptr;
    int capacity = 0;
    const char *algorithm = nullptr;
};

struct HashSpec {
    const char *qca;
    const char *java;
    int size;
    int block;
};
constexpr HashSpec hashes[] = {
    {"md5", "MD5", 16, 64},
    {"sha1", "SHA-1", 20, 64},
    {"sha224", "SHA-224", 28, 64},
    {"sha256", "SHA-256", 32, 64},
    {"sha384", "SHA-384", 48, 128},
    {"sha512", "SHA-512", 64, 128},
};

QString macName(const HashSpec &spec)
{
    return QStringLiteral("hmac(%1)").arg(QLatin1String(spec.qca));
}

class AndroidHash : public HashContext
{
public:
    AndroidHash(Provider *p, const QString &type, HashSpec spec, const DigestApi &api)
        : HashContext(p, type), spec(spec), digest(api) { clear(); }
    Context *clone() const override { return new AndroidHash(*this); }
    void clear() override { digest.setup(spec.java); }
    void update(const MemoryRegion &input) override { digest.update(input); }
    MemoryRegion final() override
    {
        auto result = digest.final();
        if (result.isEmpty())
            clear();
        return result;
    }
private:
    HashSpec spec;
    Digest digest;
};

// JCA Mac implementations need not support clone(). Construct RFC 2104 HMAC
// from the cloneable native MessageDigest instead of retaining a message log.
class AndroidMac : public MACContext
{
public:
    AndroidMac(Provider *p, const QString &type, HashSpec spec, const DigestApi &api)
        : MACContext(p, type), spec(spec), api(api), inner(api), outer(api) {}
    Context *clone() const override { return new AndroidMac(*this); }
    KeyLength keyLength() const override { return anyKeyLength(); }
    void setup(const SymmetricKey &key) override
    {
        inner.clear();
        outer.clear();
        SecureArray normalized(key);
        if (key.size() > spec.block) {
            Digest digest(api);
            if (!digest.setup(spec.java) || !digest.update(key))
                return;
            normalized = digest.final();
            if (normalized.size() != spec.size)
                return;
        }
        SecureArray ipad(spec.block, 0x36), opad(spec.block, 0x5c);
        for (int i = 0; i < normalized.size(); ++i) {
            ipad[i] ^= normalized.at(i);
            opad[i] ^= normalized.at(i);
        }
        if (!inner.setup(spec.java) || !outer.setup(spec.java) || !inner.update(ipad) || !outer.update(opad)) {
            inner.clear();
            outer.clear();
        }
    }
    void update(const MemoryRegion &input) override { inner.update(input); }
    void final(MemoryRegion *out) override
    {
        *out = SecureArray();
        auto value = inner.final();
        if (value.size() == spec.size && outer.update(value))
            *out = outer.final();
        inner.clear();
        outer.clear();
    }
private:
    HashSpec spec;
    const DigestApi &api;
    Digest inner, outer;
};

class AndroidRandom : public RandomContext
{
public:
    AndroidRandom(Provider *p, const RandomApi &api) : RandomContext(p), api(api) { initialize(); }
    AndroidRandom(const AndroidRandom &other) : RandomContext(other), api(other.api) { initialize(); }
    ~AndroidRandom() override
    {
        if (random) {
            Jni j;
            if (j.env)
                j.env->DeleteGlobalRef(random);
        }
    }
    Context *clone() const override { return new AndroidRandom(*this); }
    SecureArray nextBytes(int size) override
    {
        if (size <= 0 || !random)
            return {};
        Jni j;
        SecureArray result(size);
        const int chunk = std::min(size, 65536);
        JavaBytes bytes(j, chunk);
        if (!bytes.value)
            return {};
        for (int offset = 0; offset < size;) {
            const int count = std::min(size - offset, chunk);
            if (!j.invoke(random, api.nextBytes, bytes.value))
                return {};
            j.env->GetByteArrayRegion(bytes.value, 0, count, reinterpret_cast<jbyte *>(result.data() + offset));
            if (!j.check())
                return {};
            offset += count;
        }
        return result;
    }
private:
    void initialize()
    {
        if (api.valid()) {
            Jni j;
            random = j.retain(j.create(api.cls, api.constructor));
        }
    }
    const RandomApi &api;
    jobject random = nullptr;
};

bool gcm(const GcmApi &api, bool encode, const SymmetricKey &key, const InitializationVector &iv,
         AuthTag &tag, const char *data, int size, SecureArray &out)
{
    out.clear();
    if (!api.valid())
        return false;
    Jni j;
    auto cipher = j.instance(api.cipher, api.instance, "AES/GCM/NoPadding");
    JavaBytes keyBytes(j, key.size()), ivBytes(j, iv.size());
    if (!cipher || !keyBytes.write(key.constData(), key.size()) || !ivBytes.write(iv.constData(), iv.size()))
        return false;
    auto aes = j.env->NewStringUTF("AES");
    if (!j.check() || !aes)
        return false;
    auto keyObject = j.create(api.key, api.keyConstructor, keyBytes.value, aes);
    auto params = j.create(api.params, api.paramsConstructor, jint(tag.size() * 8), ivBytes.value);
    if (!keyObject || !params
        || !j.invoke(cipher, api.init,
                     jint(encode ? 1 : 2), keyObject, params))
        return false;
    JavaBytes input(j, size + (encode ? 0 : tag.size()));
    if (!input.write(data, size) || (!encode && !input.write(tag.constData(), tag.size(), size)))
        return false;
    JavaBytes result(j, static_cast<jbyteArray>(j.call(cipher, api.doFinal, input.value)));
    if (result.size() != size + (encode ? tag.size() : 0))
        return false;
    if (!result.read(out, size))
        return false;
    if (encode) {
        SecureArray auth;
        if (!result.read(auth, tag.size(), size)) {
            out.clear();
            return false;
        }
        tag = AuthTag(auth);
    }
    return true;
}

class AndroidGcm : public CipherContext
{
public:
    AndroidGcm(Provider *p, const QString &type, int keyBytes, const GcmApi &api)
        : CipherContext(p, type), api(api), keyBytes(keyBytes) {}
    Context *clone() const override { return new AndroidGcm(*this); }
    KeyLength keyLength() const override { return KeyLength(keyBytes, keyBytes, 1); }
    int blockSize() const override { return 1; }
    AuthTag tag() const override { return authTag; }
    void setup(Direction direction, const SymmetricKey &newKey, const InitializationVector &newIv,
               const AuthTag &newTag) override
    {
        discard();
        authTag = newTag;
        encode = direction == Encode;
        if (newKey.size() != keyBytes || newIv.isEmpty() || newTag.size() < 12 || newTag.size() > 16)
            return;
        key = newKey;
        iv = newIv;
        active = true;
    }
    bool update(const SecureArray &in, SecureArray *out) override
    {
        out->clear();
        if (!active || in.size() > maxMessage - used) {
            discard();
            return false;
        }
        if (in.isEmpty())
            return true;
        const int required = used + in.size();
        if (required > buffer.size() && !buffer.resize(std::max(required, std::min(maxMessage, std::max(4096, buffer.size() * 2))))) {
            discard();
            return false;
        }
        std::memcpy(buffer.data() + used, in.constData(), in.size());
        used = required;
        return true;
    }
    bool final(SecureArray *out) override
    {
        out->clear();
        const bool ok = active && gcm(api, encode, key, iv, authTag, buffer.constData(), used, *out);
        discard();
        if (!ok)
            out->clear();
        return ok;
    }
private:
    void discard()
    {
        active = false;
        key.clear();
        iv.clear();
        buffer.clear();
        used = 0;
    }
    // Cipher is not cloneable in JCA. Bound the copy-on-write replay buffer
    // and never release GCM plaintext before authentication succeeds.
    static constexpr int maxMessage = 16 * 1024 * 1024;
    const GcmApi &api;
    int keyBytes;
    int used = 0;
    bool encode = false, active = false;
    SymmetricKey key;
    InitializationVector iv;
    AuthTag authTag;
    SecureArray buffer;
};

QString gcmName(int bytes)
{
    return QStringLiteral("aes%1-gcm").arg(bytes * 8);
}

class AndroidProvider : public Provider
{
public:
    int qcaVersion() const override { return QCA_VERSION; }
    QString name() const override { return QStringLiteral("qca-android"); }
    QStringList features() const override
    {
        // Aggregate feature queries can precede Provider::init(). Probe once
        // on the first query, with synchronization for concurrent callers.
        std::call_once(probed, [this] { const_cast<AndroidProvider *>(this)->probe(); });
        return available;
    }
    void init() override { features(); }
private:
    void probe()
    {
        api = std::make_unique<JcaApi>();
        AndroidRandom random(this, api->random);
        if (random.nextBytes(1).size() == 1)
            available << QStringLiteral("random");
        for (const auto &spec : hashes) {
            Digest digest(api->digest);
            if (!digest.setup(spec.java))
                continue;
            Digest copy(digest);
            if (copy.final().size() == spec.size && digest.final().size() == spec.size) {
                available << QLatin1String(spec.qca) << macName(spec);
                const QString algorithm = QLatin1String(spec.qca);
                if (algorithm != QLatin1String("md5"))
                    available << QStringLiteral("pbkdf2(%1)").arg(algorithm);
                if (algorithm.startsWith(QLatin1String("sha2")) || algorithm == QLatin1String("sha384")
                    || algorithm == QLatin1String("sha512"))
                    available << QStringLiteral("hkdf(%1)").arg(algorithm);
            }
        }
        available << QStringLiteral("argon2id");
        for (int size : {16, 24, 32}) {
            SymmetricKey key{SecureArray(size)};
            InitializationVector iv{SecureArray(12)};
            AuthTag tag(16);
            SecureArray encrypted, decrypted;
            if (gcm(api->gcm, true, key, iv, tag, "", 0, encrypted)
                && gcm(api->gcm, false, key, iv, tag, "", 0, decrypted))
                available << gcmName(size);
        }
    }
public:
    Context *createContext(const QString &type) override
    {
        if (!features().contains(type))
            return nullptr;
        if (type == QLatin1String("random"))
            return new AndroidRandom(this, api->random);
        if (type == QLatin1String("argon2id"))
            return QcaPortable::createArgon2idContext(this);
        for (const auto &spec : hashes) {
            if (type == QLatin1String(spec.qca))
                return new AndroidHash(this, type, spec, api->digest);
            if (type == macName(spec))
                return new AndroidMac(this, type, spec, api->digest);
            const QString algorithm = QLatin1String(spec.qca);
            if (type == QStringLiteral("hkdf(%1)").arg(algorithm))
                return new QcaPortable::HmacHkdfContext(this, algorithm, spec.size);
            if (type == QStringLiteral("pbkdf2(%1)").arg(algorithm))
                return new QcaPortable::HmacPbkdf2Context(this, algorithm, spec.size);
        }
        for (int size : {16, 24, 32})
            if (type == gcmName(size))
                return new AndroidGcm(this, type, size, api->gcm);
        return nullptr;
    }
private:
    std::unique_ptr<JcaApi> api;
    mutable std::once_flag probed;
    QStringList available;
};

} // namespace

class qca_android : public QObject, public QCAPlugin
{
    Q_OBJECT
    Q_PLUGIN_METADATA(IID QCA_PLUGIN_IID)
    Q_INTERFACES(QCAPlugin)
public:
    Provider *createProvider() override { return new AndroidProvider; }
};

#include "qca-android.moc"

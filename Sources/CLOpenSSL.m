#import "Bridge.h"
#import <OpenSSL/OpenSSL.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

NSString * const CLTlsErrorDomain = @"CLTlsErrorDomain";

static NSError *CLError(NSInteger code, NSString *msg) {
    return [NSError errorWithDomain:CLTlsErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey: msg ?: @"socket error"}];
}

@implementation CLTlsSocket {
    int _fd;
    int _timeoutMs;
    SSL_CTX *_ctx;
    SSL *_ssl;
    BOOL _closed;
}

- (nullable instancetype)initWithHost:(NSString *)host
                                 port:(int)port
                            timeoutMs:(int)timeoutMs
                                error:(NSError **)error {
    self = [super init];
    if (!self) return nil;
    _fd = -1;
    _timeoutMs = MAX(timeoutMs, 1000);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    char portStr[16];
    snprintf(portStr, sizeof(portStr), "%d", port);
    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host.UTF8String, portStr, &hints, &res);
    if (gai != 0 || !res) {
        if (error) *error = CLError(3, [NSString stringWithFormat:@"无法解析地址 %@: %s", host, gai_strerror(gai)]);
        return nil;
    }

    int fd = -1;
    int lastErr = 0;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) { lastErr = errno; continue; }
        int flags = fcntl(fd, F_GETFL, 0);
        fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        int r = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (r < 0 && errno == EINPROGRESS) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(fd, &wfds);
            struct timeval tv;
            tv.tv_sec = _timeoutMs / 1000;
            tv.tv_usec = (_timeoutMs % 1000) * 1000;
            int sr = select(fd + 1, NULL, &wfds, NULL, &tv);
            if (sr > 0) {
                int soErr = 0;
                socklen_t slen = sizeof(soErr);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &slen);
                if (soErr == 0) {
                    r = 0;
                } else {
                    errno = soErr;
                    r = -1;
                }
            } else {
                lastErr = (sr == 0) ? ETIMEDOUT : errno;
                if (sr == 0) {
                    if (error) *error = CLError(1, [NSString stringWithFormat:@"连接 %@:%d 超时", host, port]);
                } else {
                    if (error) *error = CLError(3, [NSString stringWithFormat:@"连接 %@:%d 失败: %s", host, port, strerror(lastErr)]);
                }
                close(fd);
                fd = -1;
                continue;
            }
        }
        if (r < 0) {
            lastErr = errno;
            if (error) *error = CLError(3, [NSString stringWithFormat:@"连接 %@:%d 失败: %s", host, port, strerror(lastErr)]);
            close(fd);
            fd = -1;
            continue;
        }
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        if (error && !*error) *error = CLError(lastErr == ETIMEDOUT ? 1 : 3, @"连接失败");
        return nil;
    }
    _fd = fd;
    _closed = NO;
    [self setTimeoutMs:_timeoutMs];
    return self;
}

- (void)dealloc {
    [self close];
}

- (void)setTimeoutMs:(int)ms {
    _timeoutMs = MAX(ms, 100);
    if (_fd < 0) return;
    struct timeval tv;
    tv.tv_sec = _timeoutMs / 1000;
    tv.tv_usec = (_timeoutMs % 1000) * 1000;
    setsockopt(_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

- (BOOL)isAlive {
    return !_closed && _fd >= 0;
}

- (void)close {
    if (_closed) return;
    _closed = YES;
    if (_ssl) {
        SSL_shutdown(_ssl);
        SSL_free(_ssl);
        _ssl = NULL;
    }
    if (_ctx) {
        SSL_CTX_free(_ctx);
        _ctx = NULL;
    }
    if (_fd >= 0) {
        shutdown(_fd, SHUT_RDWR);
        close(_fd);
        _fd = -1;
    }
}

- (BOOL)upgradeTLSWithKeyPEM:(NSData *)keyPEM
                     certPEM:(NSData *)certPEM
                       error:(NSError **)error {
    if (_closed || _fd < 0) {
        if (error) *error = CLError(2, @"连接已断开");
        return NO;
    }
    if (_ssl) return YES;

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        if (error) *error = CLError(4, @"TLS 初始化失败");
        return NO;
    }
    SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_mode(ctx, SSL_MODE_AUTO_RETRY);

    BIO *kbio = BIO_new_mem_buf(keyPEM.bytes, (int)keyPEM.length);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    BIO_free(kbio);
    BIO *cbio = BIO_new_mem_buf(certPEM.bytes, (int)certPEM.length);
    X509 *cert = PEM_read_bio_X509(cbio, NULL, NULL, NULL);
    BIO_free(cbio);

    if (!pkey || !cert) {
        if (pkey) EVP_PKEY_free(pkey);
        if (cert) X509_free(cert);
        SSL_CTX_free(ctx);
        if (error) *error = CLError(4, @"加载本机 ADB 证书或私钥失败");
        return NO;
    }
    int ok = SSL_CTX_use_certificate(ctx, cert);
    if (ok == 1) ok = SSL_CTX_use_PrivateKey(ctx, pkey);
    if (ok == 1) ok = SSL_CTX_check_private_key(ctx);
    EVP_PKEY_free(pkey);
    X509_free(cert);
    if (ok != 1) {
        SSL_CTX_free(ctx);
        if (error) *error = CLError(4, @"本机 ADB 证书与私钥不匹配");
        return NO;
    }

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, _fd);
    SSL_set_connect_state(ssl);
    int r = SSL_connect(ssl);
    if (r != 1) {
        unsigned long e = ERR_get_error();
        char buf[256] = {0};
        if (e) ERR_error_string_n(e, buf, sizeof(buf));
        NSString *msg = [NSString stringWithFormat:@"TLS 握手失败: %s%s", buf, (errno ? strerror(errno) : "")];
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        if (error) *error = (errno == EAGAIN || errno == EWOULDBLOCK) ? CLError(1, @"TLS 握手超时") : CLError(4, msg);
        return NO;
    }
    _ctx = ctx;
    _ssl = ssl;
    return YES;
}

- (nullable NSData *)readExactly:(NSUInteger)length error:(NSError **)error {
    if (_closed || _fd < 0) {
        if (error) *error = CLError(2, @"ADB连接已断开");
        return nil;
    }
    if (length == 0) return [NSData data];
    NSMutableData *out = [NSMutableData dataWithCapacity:length];
    uint8_t tmp[16384];
    while (out.length < length) {
        size_t want = MIN(sizeof(tmp), (size_t)(length - out.length));
        ssize_t n = -1;
        if (_ssl) {
            errno = 0;
            int r = SSL_read(_ssl, tmp, (int)want);
            if (r > 0) {
                n = r;
            } else {
                int e = SSL_get_error(_ssl, r);
                if (e == SSL_ERROR_ZERO_RETURN) {
                    if (error) *error = CLError(2, @"ADB连接已断开");
                    return nil;
                }
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (error) *error = CLError(1, @"读取超时");
                    return nil;
                }
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
                    continue;
                }
                if (e == SSL_ERROR_SYSCALL && errno == EINTR) continue;
                unsigned long oe = ERR_get_error();
                char buf[256] = {0};
                if (oe) ERR_error_string_n(oe, buf, sizeof(buf));
                if (error) *error = CLError(4, [NSString stringWithFormat:@"TLS 读取失败: %s", buf]);
                return nil;
            }
        } else {
            n = recv(_fd, tmp, want, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (error) *error = CLError(1, @"读取超时");
                    return nil;
                }
                if (error) *error = CLError(3, [NSString stringWithFormat:@"读取失败: %s", strerror(errno)]);
                return nil;
            }
            if (n == 0) {
                if (error) *error = CLError(2, @"ADB连接已断开");
                return nil;
            }
        }
        if (n > 0) [out appendBytes:tmp length:(NSUInteger)n];
    }
    return out;
}

- (BOOL)writeData:(NSData *)data error:(NSError **)error {
    if (_closed || _fd < 0) {
        if (error) *error = CLError(2, @"ADB连接已断开");
        return NO;
    }
    const uint8_t *bytes = data.bytes;
    NSUInteger total = data.length;
    NSUInteger done = 0;
    while (done < total) {
        size_t chunk = MIN(total - done, (NSUInteger)65536);
        ssize_t n = -1;
        if (_ssl) {
            errno = 0;
            int r = SSL_write(_ssl, bytes + done, (int)chunk);
            if (r > 0) {
                n = r;
            } else {
                int e = SSL_get_error(_ssl, r);
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (error) *error = CLError(1, @"写入超时");
                    return NO;
                }
                if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) continue;
                if (e == SSL_ERROR_ZERO_RETURN) {
                    if (error) *error = CLError(2, @"ADB连接已断开");
                    return NO;
                }
                unsigned long oe = ERR_get_error();
                char buf[256] = {0};
                if (oe) ERR_error_string_n(oe, buf, sizeof(buf));
                if (error) *error = CLError(4, [NSString stringWithFormat:@"TLS 写入失败: %s", buf]);
                return NO;
            }
        } else {
            n = send(_fd, bytes + done, chunk, 0);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    if (error) *error = CLError(1, @"写入超时");
                    return NO;
                }
                if (error) *error = CLError(3, [NSString stringWithFormat:@"写入失败: %s", strerror(errno)]);
                return NO;
            }
            if (n == 0) {
                if (error) *error = CLError(2, @"ADB连接已断开");
                return NO;
            }
        }
        done += (NSUInteger)n;
    }
    return YES;
}

- (nullable NSData *)exportKeyingMaterialWithLabel:(NSData *)label
                                            length:(int)length
                                             error:(NSError **)error {
    if (!_ssl) {
        if (error) *error = CLError(4, @"TLS 尚未建立");
        return nil;
    }
    NSMutableData *out = [NSMutableData dataWithLength:(NSUInteger)length];
    if (SSL_export_keying_material(_ssl, out.mutableBytes, (size_t)length,
                                   label.bytes, label.length, NULL, 0, 0) != 1) {
        if (error) *error = CLError(4, @"导出 TLS keying material 失败");
        return nil;
    }
    return out;
}

@end

@implementation CLAdbKey

+ (NSString *)keyPath:(NSString *)dir { return [dir stringByAppendingPathComponent:@"adb_key.pem"]; }
+ (NSString *)certPath:(NSString *)dir { return [dir stringByAppendingPathComponent:@"adb_cert.pem"]; }

+ (NSData *)pemFromBIO:(BIO *)bio {
    char *ptr = NULL;
    long len = BIO_get_mem_data(bio, &ptr);
    if (len <= 0 || !ptr) return nil;
    return [NSData dataWithBytes:ptr length:(NSUInteger)len];
}

+ (EVP_PKEY *)loadKeyAtDir:(NSString *)dir {
    NSData *pem = [self readPrivateKeyPEMAtDir:dir];
    if (!pem) return NULL;
    BIO *bio = BIO_new_mem_buf(pem.bytes, (int)pem.length);
    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);
    return pkey;
}

+ (BOOL)ensureKeyAtDir:(NSString *)dir {
    [self ensureKeyAndCertAtDir:dir error:NULL];
    EVP_PKEY *pk = [self loadKeyAtDir:dir];
    if (!pk) return NO;
    EVP_PKEY_free(pk);
    return YES;
}

+ (void)ensureKeyAndCertAtDir:(NSString *)dir error:(NSError **)error {
    NSFileManager *fm = [NSFileManager defaultManager];
    [fm createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *kp = [self keyPath:dir];
    NSString *cp = [self certPath:dir];
    NSData *kpem = [NSData dataWithContentsOfFile:kp];
    NSData *cpem = [NSData dataWithContentsOfFile:cp];
    if (kpem.length > 100 && cpem.length > 100) {
        EVP_PKEY *pk = [self loadKeyAtDir:dir];
        if (pk) { EVP_PKEY_free(pk); return; }
    }

    EVP_PKEY *pkey = EVP_RSA_gen(2048);
    if (!pkey) {
        if (error) *error = CLError(4, @"生成 RSA 密钥失败");
        return;
    }
    X509 *x = X509_new();
    if (!x) {
        EVP_PKEY_free(pkey);
        if (error) *error = CLError(4, @"生成证书失败");
        return;
    }
    X509_set_version(x, 2);
    BIGNUM *serial = BN_new();
    BN_rand(serial, 62, BN_RAND_TOP_ONE, BN_RAND_BOTTOM_ANY);
    BN_to_ASN1_INTEGER(serial, X509_get_serialNumber(x));
    BN_free(serial);
    X509_gmtime_adj(X509_getm_notBefore(x), -86400L);
    X509_gmtime_adj(X509_getm_notAfter(x), 3650L * 86400L);
    X509_set_pubkey(x, pkey);
    X509_NAME *name = X509_get_subject_name(x);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (const unsigned char *)"carlink", -1, -1, 0);
    X509_set_issuer_name(x, name);
    if (X509_sign(x, pkey, EVP_sha256()) <= 0) {
        X509_free(x);
        EVP_PKEY_free(pkey);
        if (error) *error = CLError(4, @"自签名证书失败");
        return;
    }

    BIO *kbio = BIO_new(BIO_s_mem());
    PEM_write_bio_PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL);
    NSData *kpData = [self pemFromBIO:kbio];
    BIO_free(kbio);

    BIO *cbio = BIO_new(BIO_s_mem());
    PEM_write_bio_X509(cbio, x);
    NSData *cpData = [self pemFromBIO:cbio];
    BIO_free(cbio);

    X509_free(x);
    EVP_PKEY_free(pkey);

    if (!kpData || !cpData) {
        if (error) *error = CLError(4, @"导出证书失败");
        return;
    }
    [kpData writeToFile:kp atomically:YES];
    [cpData writeToFile:cp atomically:YES];
    chmod(kp.UTF8String, 0600);
    chmod(cp.UTF8String, 0600);
}

+ (nullable NSData *)readPrivateKeyPEMAtDir:(NSString *)dir {
    return [NSData dataWithContentsOfFile:[self keyPath:dir]];
}

+ (nullable NSData *)readCertPEMAtDir:(NSString *)dir {
    return [NSData dataWithContentsOfFile:[self certPath:dir]];
}

static void appendU32LE(NSMutableData *d, uint32_t v) {
    uint8_t b[4];
    b[0] = (uint8_t)(v & 0xff);
    b[1] = (uint8_t)((v >> 8) & 0xff);
    b[2] = (uint8_t)((v >> 16) & 0xff);
    b[3] = (uint8_t)((v >> 24) & 0xff);
    [d appendBytes:b length:4];
}

+ (nullable NSData *)adbPublicKeyWithDir:(NSString *)dir
                              deviceName:(NSString *)deviceName
                                   error:(NSError **)error {
    EVP_PKEY *pkey = [self loadKeyAtDir:dir];
    if (!pkey) {
        if (error) *error = CLError(4, @"读取 ADB 私钥失败");
        return nil;
    }
    BIGNUM *n = NULL;
    if (EVP_PKEY_get_bn_param(pkey, "n", &n) != 1 || !n) {
        EVP_PKEY_free(pkey);
        if (error) *error = CLError(4, @"读取 RSA 公钥模数失败");
        return nil;
    }
    int bits = BN_num_bits(n);
    int words = (bits + 31) / 32;
    int nbytes = words * 4;

    uint8_t *modBuf = calloc(1, (size_t)nbytes);
    uint8_t *rrBuf = calloc(1, (size_t)nbytes);
    if (BN_bn2lebinpad(n, modBuf, nbytes) != nbytes) {
        free(modBuf); free(rrBuf); BN_free(n); EVP_PKEY_free(pkey);
        if (error) *error = CLError(4, @"编码 RSA 模数失败");
        return nil;
    }

    BN_CTX *bnctx = BN_CTX_new();
    BIGNUM *mod32 = BN_new();
    BIGNUM *inv = BN_new();
    BN_set_bit(mod32, 32);
    BN_mod_inverse(inv, n, mod32, bnctx);
    BN_mask_bits(inv, 32);
    uint32_t invw = (uint32_t)BN_get_word(inv);
    uint32_t n0inv = (uint32_t)(0u - invw);

    BIGNUM *rr = BN_new();
    BN_zero(rr);
    BN_set_bit(rr, 32 * words * 2);
    BN_mod(rr, rr, n, bnctx);
    if (BN_bn2lebinpad(rr, rrBuf, nbytes) != nbytes) {
        free(modBuf); free(rrBuf);
        BN_free(rr); BN_free(inv); BN_free(mod32); BN_CTX_free(bnctx);
        BN_free(n); EVP_PKEY_free(pkey);
        if (error) *error = CLError(4, @"编码 RSA RR 失败");
        return nil;
    }
    BN_free(rr);
    BN_free(inv);
    BN_free(mod32);
    BN_CTX_free(bnctx);

    NSMutableData *key = [NSMutableData data];
    appendU32LE(key, (uint32_t)words);
    appendU32LE(key, n0inv);
    [key appendBytes:modBuf length:(NSUInteger)nbytes];
    [key appendBytes:rrBuf length:(NSUInteger)nbytes];
    appendU32LE(key, 65537);
    free(modBuf);
    free(rrBuf);
    BN_free(n);
    EVP_PKEY_free(pkey);

    NSString *b64 = [key base64EncodedStringWithOptions:0];
    NSMutableData *out = [[NSString stringWithFormat:@"%@ %@", b64, deviceName] dataUsingEncoding:NSASCIIStringEncoding].mutableCopy;
    uint8_t zero = 0;
    [out appendBytes:&zero length:1];
    return out;
}

+ (nullable NSData *)signSHA1RSAWithDir:(NSString *)dir
                                   data:(NSData *)data
                                  error:(NSError **)error {
    EVP_PKEY *pkey = [self loadKeyAtDir:dir];
    if (!pkey) {
        if (error) *error = CLError(4, @"读取 ADB 私钥失败");
        return nil;
    }
    EVP_MD_CTX *mctx = EVP_MD_CTX_new();
    size_t sigLen = (size_t)EVP_PKEY_size(pkey);
    NSMutableData *sig = [NSMutableData dataWithLength:sigLen];
    int ok = EVP_DigestSignInit(mctx, NULL, EVP_sha1(), NULL, pkey);
    if (ok == 1) ok = EVP_DigestSignUpdate(mctx, data.bytes, data.length);
    if (ok == 1) ok = EVP_DigestSignFinal(mctx, sig.mutableBytes, &sigLen);
    EVP_MD_CTX_free(mctx);
    EVP_PKEY_free(pkey);
    if (ok != 1) {
        if (error) *error = CLError(4, @"RSA 签名失败");
        return nil;
    }
    sig.length = sigLen;
    return sig;
}

@end
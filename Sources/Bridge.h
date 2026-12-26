#ifndef BRIDGE_H
#define BRIDGE_H

#include <stdint.h>
#include <stddef.h>

#ifdef __OBJC__
#import <Foundation/Foundation.h>

extern NSString * const CLTlsErrorDomain;
// NSError codes in CLTlsErrorDomain:
// 1 = timeout, 2 = closed, 3 = tcp error, 4 = tls error

@interface CLTlsSocket : NSObject
- (nullable instancetype)initWithHost:(NSString *)host
                                 port:(int)port
                            timeoutMs:(int)timeoutMs
                                error:(NSError **)error
    NS_SWIFT_NAME(init(host:port:timeoutMs:));
- (BOOL)upgradeTLSWithKeyPEM:(NSData *)keyPEM
                     certPEM:(NSData *)certPEM
                       error:(NSError **)error
    NS_SWIFT_NAME(upgradeTLS(withKeyPEM:certPEM:));
- (nullable NSData *)readExactly:(NSUInteger)length
                           error:(NSError **)error
    NS_SWIFT_NAME(readExactly(_:));
- (BOOL)writeData:(NSData *)data error:(NSError **)error
    NS_SWIFT_NAME(writeData(_:));
- (void)setTimeoutMs:(int)ms;
- (BOOL)isAlive;
- (void)close;
- (nullable NSData *)exportKeyingMaterialWithLabel:(NSData *)label
                                            length:(int)length
                                             error:(NSError **)error
    NS_SWIFT_NAME(exportKeyingMaterial(withLabel:length:));
@end

@interface CLAdbKey : NSObject
+ (BOOL)ensureKeyAtDir:(NSString *)dir NS_SWIFT_NAME(ensureKey(atDir:));
+ (void)ensureKeyAndCertAtDir:(NSString *)dir error:(NSError **)error;
+ (nullable NSData *)readPrivateKeyPEMAtDir:(NSString *)dir
    NS_SWIFT_NAME(readPrivateKeyPEM(atDir:));
+ (nullable NSData *)readCertPEMAtDir:(NSString *)dir
    NS_SWIFT_NAME(readCertPEM(atDir:));
+ (nullable NSData *)adbPublicKeyWithDir:(NSString *)dir
                              deviceName:(NSString *)deviceName
                                   error:(NSError **)error
    NS_SWIFT_NAME(adbPublicKey(withDir:deviceName:));
+ (nullable NSData *)signSHA1RSAWithDir:(NSString *)dir
                                   data:(NSData *)data
                                  error:(NSError **)error
    NS_SWIFT_NAME(signSHA1RSA(withDir:data:));
@end
#endif /* __OBJC__ */

#ifdef __cplusplus
extern "C" {
#endif

void *cl_spake2_new(int role, const uint8_t *myName, size_t myLen,
                    const uint8_t *theirName, size_t theirLen);
int cl_spake2_msg(void *ctx, const uint8_t *pwd, size_t pwdLen,
                  uint8_t *out, size_t *outLen);
int cl_spake2_process(void *ctx, const uint8_t *peer, size_t peerLen,
                      uint8_t *out, size_t *outLen);
void cl_spake2_free(void *ctx);

// Minimal raw-deflate wrapper for reading AndroidManifest.xml from APK zip.
int cl_inflate_raw(const uint8_t *src, size_t srcLen,
                   uint8_t *dst, size_t *dstLen);

#ifdef __cplusplus
}
#endif

#endif
/* Optional one-connection observer. No application data and no session reuse.
 * Trust failures are retained diagnostically; they never become verified=true.
 * Build against OpenSSL >=3.5. POSIX helper; the Go library has no CGO dependency.
 */
#define _POSIX_C_SOURCE 200809L
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or later is required"
#endif
#include <arpa/inet.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int verify_error = X509_V_OK;
static void fail(const char *msg) { fprintf(stderr, "%s\n", msg); ERR_print_errors_fp(stderr); exit(1); }
static int observe_verify(int ok, X509_STORE_CTX *ctx) {
    if (!ok && verify_error == X509_V_OK) verify_error = X509_STORE_CTX_get_error(ctx);
    return 1; /* diagnostic handshake only; no application traffic */
}
static void quoted(const char *s) {
    putchar('"');
    if (s) for (const unsigned char *p=(const unsigned char *)s; *p; p++) {
        if (*p=='"' || *p=='\\') { putchar('\\'); putchar(*p); }
        else if (*p < 32 || *p >= 127) printf("\\u%04x", *p);
        else putchar(*p);
    }
    putchar('"');
}
static void certificates(STACK_OF(X509) *chain) {
    putchar('[');
    int count = chain ? sk_X509_num(chain) : 0;
    if (count > 64) fail("certificate count exceeds 64");
    for (int i=0; i<count; i++) {
        unsigned char *der=NULL;
        int n=i2d_X509(sk_X509_value(chain,i), &der);
        if (n <= 0 || n > (1<<20)) fail("certificate size invalid");
        unsigned char *encoded=OPENSSL_malloc(4*((n+2)/3)+1);
        if (!encoded) fail("allocation failed");
        EVP_EncodeBlock(encoded, der, n);
        if (i) putchar(',');
        quoted((const char *)encoded);
        OPENSSL_free(encoded); OPENSSL_free(der);
    }
    putchar(']');
}
int main(int argc, char **argv) {
    if (argc != 9) fail("usage: observer HOST PORT NAME GROUPS TLS_VERSION CA_FILE_OR_DASH TIMEOUT_MS SIGALGS_OR_DASH");
    char *end=NULL;
    long timeout=strtol(argv[7], &end, 10);
    if (*end || timeout<1 || timeout>60000) fail("invalid timeout");
    alarm((unsigned)((timeout+999)/1000)+1);
    signal(SIGPIPE, SIG_IGN);
    struct addrinfo hints={0}, *addresses=NULL;
    hints.ai_socktype=SOCK_STREAM; hints.ai_family=AF_UNSPEC;
    if (getaddrinfo(argv[1],argv[2],&hints,&addresses)) fail("address resolution failed");
    int fd=-1;
    for (struct addrinfo *a=addresses;a;a=a->ai_next) {
        fd=socket(a->ai_family,a->ai_socktype,a->ai_protocol);
        if (fd<0) continue;
        if (connect(fd,a->ai_addr,a->ai_addrlen)==0) break;
        close(fd);fd=-1;
    }
    freeaddrinfo(addresses);
    if (fd<0) fail("connection failed");
    SSL_CTX *ctx=SSL_CTX_new(TLS_client_method());
    if (!ctx) fail("SSL context failed");
    int version=strcmp(argv[5],"TLS 1.3")==0 ? TLS1_3_VERSION : strcmp(argv[5],"TLS 1.2")==0 ? TLS1_2_VERSION : 0;
    if (!version || !SSL_CTX_set_min_proto_version(ctx,version) || !SSL_CTX_set_max_proto_version(ctx,version)) fail("invalid TLS version");
    if (!SSL_CTX_set1_groups_list(ctx,argv[4])) fail("unsupported group");
    if (strcmp(argv[8],"-") && !SSL_CTX_set1_sigalgs_list(ctx,argv[8])) fail("unsupported signature scheme");
    if (strcmp(argv[6],"-")==0) {
        if (!SSL_CTX_set_default_verify_paths(ctx)) fail("system trust failed");
    } else if (!SSL_CTX_load_verify_file(ctx,argv[6])) fail("exclusive trust file failed");
    SSL_CTX_set_verify(ctx,SSL_VERIFY_PEER,observe_verify);
    SSL_CTX_set_session_cache_mode(ctx,SSL_SESS_CACHE_OFF);
    SSL *ssl=SSL_new(ctx);
    if (!ssl || !SSL_set_fd(ssl,fd)) fail("SSL connection failed");
    unsigned char ip[16];
    if (inet_pton(AF_INET,argv[3],ip)==1 || inet_pton(AF_INET6,argv[3],ip)==1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl),argv[3])) fail("IP verification setup failed");
    } else {
        if (!SSL_set_tlsext_host_name(ssl,argv[3]) || !X509_VERIFY_PARAM_set1_host(SSL_get0_param(ssl),argv[3],0)) fail("hostname verification setup failed");
    }
    X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
    if (SSL_connect(ssl)!=1) fail("TLS handshake failed");
    struct sockaddr_storage remote; socklen_t remote_len=sizeof(remote);
    char host[1025],port[32],endpoint[1100];
    if (getpeername(fd,(struct sockaddr *)&remote,&remote_len) || getnameinfo((struct sockaddr *)&remote,remote_len,host,sizeof(host),port,sizeof(port),NI_NUMERICHOST|NI_NUMERICSERV)) fail("remote address unavailable");
    snprintf(endpoint,sizeof(endpoint),strchr(host,':') ? "[%s]:%s" : "%s:%s",host,port);
    const char *sig=NULL;
    if (!SSL_get0_peer_signature_name(ssl,&sig)) sig="";
    const char *group=SSL_get0_group_name(ssl);
    long verify=verify_error ? verify_error : SSL_get_verify_result(ssl);
    printf("{\"schema\":\"pqc.openssl-observation.v1\",\"openssl_version\":"); quoted(OpenSSL_version(OPENSSL_VERSION));
    printf(",\"tls_version\":"); quoted(argv[5]);
    printf(",\"cipher_suite\":"); quoted(SSL_CIPHER_standard_name(SSL_get_current_cipher(ssl)));
    printf(",\"group\":"); quoted(group);
    printf(",\"handshake_signature\":"); quoted(sig);
    printf(",\"resumed\":%s,\"verified\":%s,\"verification_error\":",SSL_session_reused(ssl)?"true":"false",verify==X509_V_OK?"true":"false");
    quoted(verify==X509_V_OK ? "" : X509_verify_cert_error_string(verify));
    printf(",\"remote_address\":"); quoted(endpoint);
    printf(",\"peer_certificates\":"); certificates(SSL_get_peer_cert_chain(ssl));
    printf(",\"verified_chain\":"); certificates(verify==X509_V_OK ? SSL_get0_verified_chain(ssl) : NULL);
    printf("}\n");
    SSL_free(ssl); SSL_CTX_free(ctx); close(fd);
    return 0;
}

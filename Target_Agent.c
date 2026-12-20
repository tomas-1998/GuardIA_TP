#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/sysinfo.h>

#define DEFAULT_PORT 4433
#define CHALLENGE_SIZE 32
#define HASH_SIZE 32  // SHA-256 hash size
#define ENCRYPTED_PERMISSIONS_FILE "permissions_local.enc"
#define SIGNED_OUTPUT_FILE "signed_permissions_local.enc"
#define AES_SERVER_KEY "certs/aes_server.key"
#define AES_SERVER_IV "certs/aes_server.iv"
#define PERF_LOG_FILE "server_perf_metrics.log"

typedef struct {
    double rtt_sec;	   // Duration in seconds
    double cpu_seconds;    // CPU time in seconds (user + system)
    double mem_percent;    // Memory usage as % of total RAM
    double throughput_MB_s; // Throughput in MB/s
} PerfMetrics;

// This function makes sure that the duration calculated is in seconds
double calculate_rtt_sec(struct timespec start, struct timespec end) {
    return (end.tv_sec - start.tv_sec) +
           (end.tv_nsec - start.tv_nsec) / 1e9;
}

// Helper function to get the time in seconds at various points for the CPU use calculation
double timeval_to_sec(struct timeval tv) {
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

// Helper function to calculate CPU, memory, throughput along with RTT
PerfMetrics calculate_perf_metrics(struct timespec start, struct timespec end, long bytes_transferred) {
    PerfMetrics metrics = {0};

    // RTT in seconds
    metrics.rtt_sec = calculate_rtt_sec(start, end);

    // CPU usage
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    double utime_sec = timeval_to_sec(usage.ru_utime);
    double stime_sec = timeval_to_sec(usage.ru_stime);
    metrics.cpu_seconds = utime_sec + stime_sec;

    // Memory usage (% of total RAM)
    struct sysinfo sys_info;
    sysinfo(&sys_info);
    long total_ram_kb = sys_info.totalram / 1024;
    long max_rss_kb = usage.ru_maxrss; // in KB
    metrics.mem_percent = (total_ram_kb > 0) ? ((double)max_rss_kb / total_ram_kb) * 100.0 : 0.0;

    // Throughput in MB/s
    //double duration_sec = metrics.rtt_us / 1e6;
    double duration_sec = metrics.rtt_sec;
    metrics.throughput_MB_s = (duration_sec > 0) ? (bytes_transferred / (1024.0 * 1024.0)) / duration_sec : 0.0;

    return metrics;
}

// Function to display the metrics calculated in calculate_perf_metrics
void log_perf_metrics(const char *phase, PerfMetrics metrics) {
    FILE *f = fopen(PERF_LOG_FILE, "a");
    if (!f) {
        perror("Failed to open server performance log file");
        return;
    }

    fprintf(f, "[%s]\n", phase);
    fprintf(f, "  [RTT] %.6f s\n", metrics.rtt_sec);
    fprintf(f, "  [CPU] %.6f s\n", metrics.cpu_seconds);
    fprintf(f, "  [MEM] %.2f%%\n", metrics.mem_percent);
    fprintf(f, "  [THRPT] %.6f MB/s\n\n", metrics.throughput_MB_s);  // more decimals here

    fclose(f);
}


// Returns percentage of total CPU usage for the process
float get_cpu_usage() {
    static clock_t last_cpu = 0;
    static time_t last_time = 0;
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);

    clock_t now_cpu = usage.ru_utime.tv_sec * 1000000 + usage.ru_utime.tv_usec +
                      usage.ru_stime.tv_sec * 1000000 + usage.ru_stime.tv_usec;
    time_t now_time = time(NULL);

    float percent = 0.0;
    if (last_time != 0 && now_time > last_time) {
        percent = (float)(now_cpu - last_cpu) / ((now_time - last_time) * 1000000.0) * 100.0;
    }
    last_cpu = now_cpu;
    last_time = now_time;
    return percent;
}

// Returns memory usage as percentage of total system memory
float get_memory_usage() {
    struct sysinfo info;
    sysinfo(&info);
    long total = info.totalram;
    long free = info.freeram;
    return ((float)(total - free) / total) * 100.0;
}

// Measures delay in microseconds between two timevals
long measure_delay(struct timeval start, struct timeval end) {
    return (end.tv_sec - start.tv_sec) * 1000000L + (end.tv_usec - start.tv_usec);
}

// Log monitor metrics
void log_monitor_data(const char *tag, struct timeval *start_time) {
    struct timeval now;
    gettimeofday(&now, NULL);
    float cpu = get_cpu_usage();
    float mem = get_memory_usage();
    long delay = 0;
    if (start_time) delay = measure_delay(*start_time, now);

    printf("[%s] CPU Usage: %.2f%%, Memory Usage: %.2f%%, Delay: %ldus\n",
           tag, cpu, mem, delay);
}

// Initializes openssl library
void init_openssl()
{
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

// Function to cleanup OpenSSL algorithms after their use
void cleanup_openssl()
{
    EVP_cleanup();
}

// Function to create an SSL/TLS context object for a client
SSL_CTX *create_server_context()
{
    const SSL_METHOD *method = TLS_server_method();
    return SSL_CTX_new(method);
}

// Configure SSL context in order to enforce peer verification
void configure_server_context(SSL_CTX *ctx, const char *cert_file, const char *key_file, const char *ca_file,
                              const char *ciphers, int min_tls, int max_tls)
{
    // Loads certificate & private key
    if (SSL_CTX_use_certificate_file(ctx, cert_file, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    // Loads CA certificate in order to verify client
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

    // Setting cipher suites
    if (ciphers)
    {
        if (!SSL_CTX_set_cipher_list(ctx, ciphers))
        {
            fprintf(stderr, "Invalid cipher list: %s\n", ciphers);
            exit(EXIT_FAILURE);
        }
    }

    // Defining minimum/maximum TLS version
    if (min_tls)
        SSL_CTX_set_min_proto_version(ctx, min_tls);
    if (max_tls)
        SSL_CTX_set_max_proto_version(ctx, max_tls);
}

// Helper to convert hex string to byte array
int hexstr_to_bytes(const char *hexstr, unsigned char *buf, size_t bufsize) {
    size_t hexlen = strlen(hexstr);
    if (hexlen % 2 != 0 || hexlen / 2 > bufsize) return -1;

    for (size_t i = 0; i < hexlen / 2; i++) {
        if (sscanf(hexstr + 2 * i, "%2hhx", &buf[i]) != 1)
            return -1;
    }
    return hexlen / 2;
}

// Helper function to read AES key and IV from files containing hex strings and converting them to byte arrays for AES operations
void read_hex_key_iv(const char *key_path, const char *iv_path, unsigned char *key, unsigned char *iv) {
    FILE *kf = fopen(key_path, "r");
    FILE *ivf = fopen(iv_path, "r");

    if (!kf || !ivf) {
        perror("Failed to open AES key or IV file");
        exit(1);
    }

    char key_hex[65] = {0};  // 64 chars + null
    char iv_hex[33] = {0};   // 32 chars + null

    fread(key_hex, 1, 64, kf);
    fread(iv_hex, 1, 32, ivf);

    fclose(kf);
    fclose(ivf);

    if (hexstr_to_bytes(key_hex, key, 32) != 32 || hexstr_to_bytes(iv_hex, iv, 16) != 16) {
        fprintf(stderr, "Invalid AES key or IV format.\n");
        exit(1);
    }
}

// Helper function to encrypt the permissions file using the aes key shared with the client
void encrypt_aes_file(const char *input_file, const char *output_file) {
    unsigned char aes_key[32], aes_iv[16];
    read_hex_key_iv(AES_SERVER_KEY, AES_SERVER_IV, aes_key, aes_iv);

    FILE *in = fopen(input_file, "rb");
    FILE *out = fopen(output_file, "wb");

    if (!in || !out) {
        perror("Error opening input or output file");
        exit(1);
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes_key, aes_iv);

    unsigned char inbuf[1024], outbuf[1040];
    int inlen, outlen;

    while ((inlen = fread(inbuf, 1, sizeof(inbuf), in)) > 0) {
        if (!EVP_EncryptUpdate(ctx, outbuf, &outlen, inbuf, inlen)) {
            fprintf(stderr, "Encryption update failed.\n");
            exit(1);
        }
        fwrite(outbuf, 1, outlen, out);
    }

    if (!EVP_EncryptFinal_ex(ctx, outbuf, &outlen)) {
        fprintf(stderr, "Encryption finalization failed.\n");
        exit(1);
    }
    fwrite(outbuf, 1, outlen, out);

    EVP_CIPHER_CTX_free(ctx);
    fclose(in);
    fclose(out);
}

// Function to sign permissions file using the server private key
int sign_file(const char *input_file, const char *output_file, const char *private_key_file) {
    FILE *fp = fopen(private_key_file, "r");
    if (!fp) return 0;
    EVP_PKEY *pkey = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    fclose(fp);

    if (!pkey) return 0;

    FILE *in = fopen(input_file, "rb");
    if (!in) return 0;
    fseek(in, 0, SEEK_END);
    long len = ftell(in);
    fseek(in, 0, SEEK_SET);
    unsigned char *data = malloc(len);
    fread(data, 1, len, in);
    fclose(in);

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pkey_ctx = NULL;
    EVP_DigestSignInit(mdctx, &pkey_ctx, EVP_sha256(), NULL, pkey);
    EVP_DigestSignUpdate(mdctx, data, len);

    size_t siglen;
    EVP_DigestSignFinal(mdctx, NULL, &siglen);
    unsigned char *sig = malloc(siglen);
    EVP_DigestSignFinal(mdctx, sig, &siglen);

    FILE *out = fopen(output_file, "wb");
    fwrite(sig, 1, siglen, out);
    fclose(out);

    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    free(data);
    free(sig);
    return 1;
}

// Function to send a file to the client over the TLS connection
int send_file_over_ssl(const char *filename, SSL *ssl, const char *desc) {
    FILE *file = fopen(filename, "rb");
    if (!file) {
        fprintf(stderr, "Failed to open file %s\n", filename);
        return 0;
    }

    unsigned char buffer[4096];
    int total_bytes_sent = 0;
    size_t n;

    while ((n = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        int sent = 0;
        while (sent < n) {
            int ret = SSL_write(ssl, buffer + sent, n - sent);
            if (ret <= 0) {
                fprintf(stderr, "SSL_write failed while sending %s\n", desc);
                fclose(file);
                return total_bytes_sent;  // return what was sent so far
            }
            sent += ret;
        }
        total_bytes_sent += sent;
    }

    fclose(file);
    printf("%s sent: %d bytes\n", desc, total_bytes_sent);
    return total_bytes_sent;
}

// Helper function to compute a SHA-256 hash of two buffers concatenated together
int compute_combined_sha256(const unsigned char *buf1, size_t len1,
                            const unsigned char *buf2, size_t len2,
                            unsigned char *out_hash)
{
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx)
        return 0;

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
        return 0;

    if (EVP_DigestUpdate(ctx, buf1, len1) != 1)
        return 0;

    if (EVP_DigestUpdate(ctx, buf2, len2) != 1)
        return 0;

    unsigned int outlen;

    if (EVP_DigestFinal_ex(ctx, out_hash, &outlen) != 1) {
        EVP_MD_CTX_free(ctx);
        return 0;
    }

    EVP_MD_CTX_free(ctx);

    return outlen == HASH_SIZE;
}


int main(int argc, char **argv)
{
    if (argc < 6)
    {
        printf("Usage: %s <server.crt> <server.key> <ca.crt> <hash> <permissions_file> [cipher_list] [min_tls] [max_tls]\n", argv[0]);
        return 1;
    }

    const char *cert_file = argv[1];
    const char *key_file = argv[2];
    const char *ca_file = argv[3];
    const char *expected_hash_hex = argv[4];
    
    unsigned char expected_hash[HASH_SIZE];

    if (strlen(expected_hash_hex) != HASH_SIZE * 2) {
    	fprintf(stderr, "Expected hash must be a %d-character hex string.\n", HASH_SIZE * 2);
    	exit(1);
    }

    // Convert hex string to binary
    for (int i = 0; i < HASH_SIZE; ++i) {
    	if (sscanf(&expected_hash_hex[i * 2], "%2hhx", &expected_hash[i]) != 1) {
        	fprintf(stderr, "Invalid hex character in expected hash.\n");
        	exit(1);
    	}
    }
    
    const char *permissions_file = argv[5];
    const char *ciphers = argc > 6 ? argv[6] : NULL;
    int min_tls = argc > 7 ? atoi(argv[7]) : 0;
    int max_tls = argc > 8 ? atoi(argv[8]) : 0;
    
    struct timespec start_TLS, end_TLS;
    clock_gettime(CLOCK_MONOTONIC, &start_TLS);

    init_openssl();
    SSL_CTX *ctx = create_server_context();
    configure_server_context(ctx, cert_file, key_file, ca_file, ciphers, min_tls, max_tls);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(DEFAULT_PORT), .sin_addr.s_addr = INADDR_ANY};

    bind(sock, (struct sockaddr *)&addr, sizeof(addr));
    listen(sock, 1);

    printf("Server listening on port %d...\n", DEFAULT_PORT);

    while (1)
    {
        int client = accept(sock, NULL, NULL);
        SSL *ssl = SSL_new(ctx);
        SSL_set_fd(ssl, client);

        if (SSL_accept(ssl) <= 0)
        {
            ERR_print_errors_fp(stderr);
        }
        else
        {
	
	    clock_gettime(CLOCK_MONOTONIC, &end_TLS);
	    PerfMetrics metrics = calculate_perf_metrics(start_TLS, end_TLS, 0);
	    log_perf_metrics("TLS Handshake", metrics);

            //printf("[RTT] TLS connection accepted in: %.6f s\n", metrics.rtt_sec);
            //printf("[CPU] CPU time: %.6f s\n", metrics.cpu_seconds);
            //printf("[MEM] Memory usage: %.2f%%\n", metrics.mem_percent);
            //printf("[THRPT] Throughput: %.2f MB/s\n", metrics.throughput_MB_s);
            //long rtt_us_TLS = calculate_rtt_us(start_TLS, end_TLS);
            //printf("[RTT] TLS connection accepted in: %ld us\n", rtt_us_TLS);	
        
            // Send random challenge
            unsigned char challenge[CHALLENGE_SIZE];
            if (RAND_bytes(challenge, CHALLENGE_SIZE) != 1) {
            	fprintf(stderr, "Failed to generate challenge.\n");
            	SSL_shutdown(ssl);
            	SSL_free(ssl);
            	close(client);
            	SSL_CTX_free(ctx);
            	cleanup_openssl();
            	return 1;
            }
	    
	    
	    //struct timeval start_write;
	    //gettimeofday(&start_write, NULL);
	    struct timespec start_send_challenge, end_send_challenge;
	    clock_gettime(CLOCK_MONOTONIC, &start_send_challenge);
            int len_challenge = SSL_write(ssl, challenge, CHALLENGE_SIZE);
            clock_gettime(CLOCK_MONOTONIC, &end_send_challenge);

	    PerfMetrics metrics2 = calculate_perf_metrics(start_send_challenge, end_send_challenge, len_challenge);
	    log_perf_metrics("Sending challenge", metrics2);

    	    //printf("[RTT] Challenge sent in: %.6f s\n", metrics2.rtt_sec);
            //printf("[CPU] CPU time: %.6f s\n", metrics2.cpu_seconds);
            //printf("[MEM] Memory usage: %.2f%%\n", metrics2.mem_percent);
            //printf("[THRPT] Throughput: %.2f MB/s\n", metrics2.throughput_MB_s);
	    //long rtt_us_send_challenge = calculate_rtt_us(start_send_challenge, end_send_challenge);
	    //printf("[RTT] Challenge sent in: %ld us\n", rtt_us_send_challenge);
            //log_monitor_data("Challenge sent to client.\n", &start_write);
            
            
            // Receive back: Hash[challenge || TEE_agent_hash]
    	    unsigned char received_hash[HASH_SIZE];
    	    //struct timeval start_read;
	    //gettimeofday(&start_read, NULL);
	    struct timespec start_receive_challenge, end_receive_challenge;
	    clock_gettime(CLOCK_MONOTONIC, &start_receive_challenge);
    	    int bytes = SSL_read(ssl, received_hash, HASH_SIZE);
    	    

    	    if (bytes != HASH_SIZE) {
        	fprintf(stderr, "Client response size mismatch\n");
        	return 1;
    	    }
    	    
    	    unsigned char expected_combined_hash[HASH_SIZE];

	    if (!compute_combined_sha256(
        	challenge,
        	CHALLENGE_SIZE,
        	expected_hash,
        	HASH_SIZE,
        	expected_combined_hash))
	    {
    		fprintf(stderr,
            "Failed to compute expected combined hash.\n");
    		return 1;
	    }
    	    
    	    // Validate challenge and hash
    	    if (memcmp(received_hash, expected_combined_hash, HASH_SIZE) != 0) {
        	fprintf(stderr, "Challenge or hash mismatch\n");
    	    } else {
		clock_gettime(CLOCK_MONOTONIC, &end_receive_challenge);

            	PerfMetrics metrics3 = calculate_perf_metrics(start_receive_challenge, end_receive_challenge, bytes);
		log_perf_metrics("Receiving challenge and hash", metrics3);

            	//printf("[RTT] Challenge and hash received in: %.6f s\n", metrics3.rtt_sec);
            	//printf("[CPU] CPU time: %.6f s\n", metrics3.cpu_seconds);
            	//printf("[MEM] Memory usage: %.2f%%\n", metrics3.mem_percent);
		//printf("[THRPT] Throughput: %.2f MB/s\n", metrics3.throughput_MB_s);
        	printf("Challenge and hash verified. Client trusted.\n");
        	
        	encrypt_aes_file(permissions_file, ENCRYPTED_PERMISSIONS_FILE);
                printf("Permissions file encrypted.\n");
        	
                if (sign_file(ENCRYPTED_PERMISSIONS_FILE, SIGNED_OUTPUT_FILE, key_file)) {
                    //struct timeval start_write2;
	    	    //gettimeofday(&start_write2, NULL);
	    	    struct timespec start_permissions_file, end_permissions_file;
		    clock_gettime(CLOCK_MONOTONIC, &start_permissions_file);
                    int bytes_sent_encrypted = send_file_over_ssl(ENCRYPTED_PERMISSIONS_FILE, ssl, "Encrypted permissions file");
                    int bytes_sent_signed = send_file_over_ssl(SIGNED_OUTPUT_FILE, ssl, "Signed permissions file");
                    clock_gettime(CLOCK_MONOTONIC, &end_permissions_file);

		    // Calculate metrics
		    PerfMetrics metrics_files = calculate_perf_metrics(
    		    	start_permissions_file,
    		    	end_permissions_file,
    		    	bytes_sent_encrypted + bytes_sent_signed // total bytes sent
		    );
		    log_perf_metrics("Sending encrypted and signed permissions files", metrics_files);

		    // Print metrics
		    //printf("[RTT] Encrypted and signed permissions files sent in: %.6f s\n", metrics_files.rtt_sec);
		    //printf("[CPU] CPU time: %.6f s\n", metrics_files.cpu_seconds);
		    //printf("[MEM] Memory usage: %.2f%%\n", metrics_files.mem_percent);
		    //printf("[THRPT] Throughput: %.2f MB/s\n", metrics_files.throughput_MB_s);


		    //long rtt_us_permissions_file = calculate_rtt_us(start_permissions_file, end_permissions_file);
		    //printf("[RTT] Encrypted and signed permissions files sent in: %ld us\n", rtt_us_permissions_file);
                    //log_monitor_data("Encrypted and signed permissions files sent to client.\n", &start_write2);
                } else {
                    fprintf(stderr, "Failed to sign permissions file.\n");
                }
    	    }
        }

        SSL_shutdown(ssl);
        SSL_free(ssl);
        close(client);
    }

    close(sock);
    SSL_CTX_free(ctx);
    cleanup_openssl();
    return 0;
}

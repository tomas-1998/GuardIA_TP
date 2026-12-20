#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/sha.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <stdbool.h>
#include <netinet/in.h>
#include <signal.h>
#include <sys/wait.h>
#include <time.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/time.h>
#include <sys/sysinfo.h>
#include <trousers/tss.h>
#include <trousers/trousers.h>
#include <tss/tss_typedef.h>
#include <pwd.h>
#include <grp.h>
#include <sched.h>

#define DEFAULT_PORT 4433
#define CHALLENGE_SIZE 32
#define HASH_SIZE 32  // SHA-256 hash size
#define MAX_SIGNATURE_SIZE 4096
#define DECRYPTED_PERMISSIONS_FILE "decrypted_permissions.dec"
#define SERVER_PUBLIC_KEY_FILE "certs/server_pubkey.pem"
#define CLIENT_PUBLIC_KEY_FILE "certs/client_pubkey.pem"
#define DECRYPTED_TOOL_FILE "tool.dec"
#define SIGNED_PERMISSIONS_FILE "signed_permissions.enc"
#define SIGNED_PT_TOOL_FILE "tool.sig"
#define ENCRYPTED_PERMISSIONS_FILE "permissions.enc"
#define AES_CLIENT_KEY "certs/aes_client.key"
#define AES_CLIENT_IV "certs/aes_client.iv"
#define AES_SERVER_KEY "certs/aes_server.key"
#define AES_SERVER_IV "certs/aes_server.iv"
#define PERF_LOG_FILE "perf_metrics.log"

#define NFLOG_GROUP 1
#define SNORT_BINARY "/usr/local/bin/snort"
#define SNORT_CONFIG "/usr/local/etc/snort/snort.lua"
#define SNORT_POLICY_RULES "snort_policy_local.rules"

#define MAX_POLICY_ENTRIES 1024
#define MAX_POLICY_PORT_RANGES 1024
#define SNORT_POLICY_SID_BASE 2000000

typedef struct {
    double rtt_sec;	   // Duration in seconds
    double cpu_seconds;    // CPU time in seconds (user + system)
    double mem_percent;    // Memory usage as % of total RAM
    double throughput_MB_s; // Throughput in MB/s
} PerfMetrics;

/*
* This function makes sure that the duration calculated is in seconds
*/
double calculate_rtt_sec(struct timespec start, struct timespec end) {
    return (end.tv_sec - start.tv_sec) +
           (end.tv_nsec - start.tv_nsec) / 1e9;
}

/*
* This function allows to change the user privileges from root user to tss user
*/
void drop_privileges_to_tss() {
    struct passwd *pw = getpwnam("tss"); // Retrieves the tss user details
    if (!pw) {
        perror("[ERROR] Could not find tss user");
        exit(EXIT_FAILURE);
    }

    /*
    * Setting the group identity to the one associated with the tss user
    */
    if (setgid(pw->pw_gid) != 0) {
        perror("[ERROR] setgid failed");
        exit(EXIT_FAILURE);
    }

    /* 
    * Ensuring that the process adopts all group memberships associated with the tss user
    */
    if (initgroups(pw->pw_name, pw->pw_gid) != 0) {
        perror("[ERROR] initgroups failed");
        exit(EXIT_FAILURE);
    }

    /*
    * Changing the user identity of the current process to the user ID of tss user
    */
    if (setuid(pw->pw_uid) != 0) {
        perror("[ERROR] setuid failed");
        exit(EXIT_FAILURE);
    }

    printf("[INFO] Dropped privileges to 'tss' (uid=%d, gid=%d)\n", pw->pw_uid, pw->pw_gid);
}


/*
* TEE check. The functions called in this function are included in the tspi library, which in turn is included in tpm-tools
*/
int check_trusted_environment() {
    TSS_HCONTEXT hContext; // context object handle
    TSS_HTPM hTPM; // TPM object handle
    TSS_RESULT result; // Result of a TSP (TCG (Trusted Computing Group) service provider) interface command (such as Tspi_Context_Create)
    UINT32 ulRespLen; // Length of the pResp parameter
    BYTE *pResp = NULL; // Pointer to the actual data of the specified attribute

    BYTE subCap[4];  // subCap for TSS_TPMCAP_PROP_OWNER
    UINT32 subCapLen = sizeof(UINT32);
    UINT32 capValue = TSS_TPMCAP_PROP_OWNER;

    memcpy(subCap, &capValue, sizeof(UINT32));

    /*
    * Establishing a connection with a local TSS system (in this case the TPM)
    */
    printf("[INFO] Creating TSS context...\n");
    result = Tspi_Context_Create(&hContext); // Returns a handle to the context object created earlier
    if (result != TSS_SUCCESS) {
        fprintf(stderr, "[ERROR] Tspi_Context_Create failed: 0x%x - %s\n", result, Trspi_Error_String(result));
        return 0;
    }

    /*
    * Retrieving the TPM object of the context created previously which represents the TPM owner
    */
    printf("[INFO] Connecting to local TSS system...\n");
    result = Tspi_Context_Connect(hContext, NULL);
    if (result != TSS_SUCCESS) {
        fprintf(stderr, "[ERROR] Tspi_Context_Connect failed: 0x%x - %s\n", result, Trspi_Error_String(result));
        Tspi_Context_Close(hContext);
        return 0;
    }

    /*
    * Retrieving the capabilities of the TPM object. 
    * The capabilities include its handle, a flag indicating the attribute to query, the length of the subCap parameter,
    * the data which indicates the attribute to query,
    * the length of the pResp parameter and a pointer to the actual data of the TSS_TPMCAP_PROP_OWNER attribute which indicates the response to the ownership query
    */
    printf("[INFO] Getting TPM object handle...\n");
    result = Tspi_Context_GetTpmObject(hContext, &hTPM);
    if (result != TSS_SUCCESS) {
        fprintf(stderr, "[ERROR] Tspi_Context_GetTpmObject failed: 0x%x - %s\n", result, Trspi_Error_String(result));
        Tspi_Context_Close(hContext);
        return 0;
    }

    /*
    * Retrieving the capabilities of the TPM object.
    * The capabilities include its handle, a flag indicating the attribute to query,
    * the length of the subCap parameter, the data which indicates the attribute to query,
    * the length of the pResp parameter and a pointer to the actual data of the TSS_TPMCAP_PROP_OWNER attribute
    * which indicates the response to the ownership query
    */
    printf("[INFO] Querying TPM for ownership status using TSS_TPMCAP_PROPERTY...\n");
    result = Tspi_TPM_GetCapability(
        hTPM,
        TSS_TPMCAP_PROPERTY,
        subCapLen,
        subCap,
        &ulRespLen,
        &pResp
    );

    if (result != TSS_SUCCESS) {
        fprintf(stderr, "[ERROR] Tspi_TPM_GetCapability failed: 0x%x - %s\n", result, Trspi_Error_String(result));
        Tspi_Context_Close(hContext);
        return 0;
    }

    /*
    * Interpret the response to the ownership query
    */
    UINT32 isOwned = *(UINT32 *)pResp;
    printf("[INFO] TPM ownership flag: %u\n", isOwned);

    Tspi_Context_FreeMemory(hContext, pResp);
    Tspi_Context_Close(hContext);

    /*
    * Verification of the TPM ownership flag variable in order to check if this code is running in the TPM
    */
    if (isOwned == 1) {
        printf("[INFO] TPM is owned and functioning.\n");
        return 1;
    } else {
        printf("[WARN] TPM is present but not owned.\n");
        return 0;
    } 
}

/*
* Initializes openssl library
*/
void init_openssl()
{
    SSL_library_init();
    SSL_load_error_strings();
    OpenSSL_add_ssl_algorithms();
}

/*
* Function to cleanup OpenSSL algorithms after their use
*/
void cleanup_openssl()
{
    EVP_cleanup();
}

/*
* Function to create an SSL/TLS context object for a client
*/
SSL_CTX *create_client_context()
{
    const SSL_METHOD *method = TLS_client_method();
    return SSL_CTX_new(method);
}

/*
* Configure SSL context in order to enforce peer verification
*/
void configure_client_context(SSL_CTX *ctx, const char *cert_file, const char *key_file, const char *ca_file,
                              const char *ciphers, int min_tls, int max_tls)
{
    /*
    * Loads certificate & private key
    */
    if (SSL_CTX_use_certificate_file(ctx, cert_file, SSL_FILETYPE_PEM) <= 0 ||
        SSL_CTX_use_PrivateKey_file(ctx, key_file, SSL_FILETYPE_PEM) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    /*
    * Loads CA certificate in order to verify server
    */
    if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) <= 0)
    {
        ERR_print_errors_fp(stderr);
        exit(EXIT_FAILURE);
    }

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);

    /*
    * Setting cipher suites
    */
    if (ciphers)
    {
        if (!SSL_CTX_set_cipher_list(ctx, ciphers))
        {
            fprintf(stderr, "Invalid cipher list: %s\n", ciphers);
            exit(EXIT_FAILURE);
        }
    }

    /*
    * Defining minimum/maximum TLS version
    */
    if (min_tls)
        SSL_CTX_set_min_proto_version(ctx, min_tls);
    if (max_tls)
        SSL_CTX_set_max_proto_version(ctx, max_tls);
}


/*
* Compute SHA-256 (hash) of a file (binary-safe) using EVP API
*/
int compute_file_sha256(const char *filepath, unsigned char *out_hash) {
    FILE *file = fopen(filepath, "rb");
    if (!file) {
        perror("Failed to open file for hashing");
        return 0;
    }

    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        fprintf(stderr, "Failed to create digest context.\n");
        fclose(file);
        return 0;
    }

    if (EVP_DigestInit_ex(mdctx, EVP_sha256(), NULL) != 1) {
        fprintf(stderr, "DigestInit failed.\n");
        EVP_MD_CTX_free(mdctx);
        fclose(file);
        return 0;
    }

    unsigned char buffer[4096];
    size_t read_len;

    while ((read_len = fread(buffer, 1, sizeof(buffer), file)) > 0) {
        if (EVP_DigestUpdate(mdctx, buffer, read_len) != 1) {
            fprintf(stderr, "DigestUpdate failed.\n");
            EVP_MD_CTX_free(mdctx);
            fclose(file);
            return 0;
        }
    }

    unsigned int len = 0;
    if (EVP_DigestFinal_ex(mdctx, out_hash, &len) != 1 || len != HASH_SIZE) {
        fprintf(stderr, "DigestFinal failed.\n");
        EVP_MD_CTX_free(mdctx);
        fclose(file);
        return 0;
    }

    EVP_MD_CTX_free(mdctx);
    fclose(file);
    return 1;
}

/*
* Helper function to verify the signature of the PT tool file and the permissions file
*/
int verify_signature(const char *data_file, const char *sig_file, const char *pubkey_file) {
    FILE *key_fp = fopen(pubkey_file, "r");
    EVP_PKEY *pubkey = PEM_read_PUBKEY(key_fp, NULL, NULL, NULL);
    fclose(key_fp);

    FILE *fp = fopen(data_file, "rb");
    fseek(fp, 0, SEEK_END);
    long data_len = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    unsigned char *data = malloc(data_len);
    fread(data, 1, data_len, fp);
    fclose(fp);

    FILE *sf = fopen(sig_file, "rb");
    fseek(sf, 0, SEEK_END);
    long sig_len = ftell(sf);
    fseek(sf, 0, SEEK_SET);
    unsigned char *sig = malloc(sig_len);
    fread(sig, 1, sig_len, sf);
    fclose(sf);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pubkey);
    EVP_DigestVerifyUpdate(ctx, data, data_len);
    int result = EVP_DigestVerifyFinal(ctx, sig, sig_len);

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pubkey);
    free(data);
    free(sig);

    return result == 1;
}


/*
* Helper to convert hex string to byte array
*/
int hexstr_to_bytes(const char *hexstr, unsigned char *buf, size_t bufsize) {
    size_t hexlen = strlen(hexstr);
    if (hexlen % 2 != 0 || hexlen / 2 > bufsize) return -1;

    for (size_t i = 0; i < hexlen / 2; i++) {
        if (sscanf(hexstr + 2*i, "%2hhx", &buf[i]) != 1)
            return -1;
    }
    return hexlen / 2;
}

/*
* Helper function to read AES key and IV from files containing hex strings and converting them to byte arrays for AES operations
*/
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

/*
* Helper function to decrypt the permissions file using the aes key shared with the server
*/
void decrypt_aes_permissions_file(const char *input_file, const char *output_file) {
    unsigned char aes_key[32], aes_iv[16];
    read_hex_key_iv(AES_SERVER_KEY, AES_SERVER_IV, aes_key, aes_iv);

    FILE *in = fopen(input_file, "rb");
    FILE *out = fopen(output_file, "wb");
    if (!in || !out) {
        perror("Error opening input or output file");
        exit(1);
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes_key, aes_iv);

    unsigned char inbuf[1024], outbuf[1040];
    int inlen, outlen;

    while ((inlen = fread(inbuf, 1, sizeof(inbuf), in)) > 0) {
        if (!EVP_DecryptUpdate(ctx, outbuf, &outlen, inbuf, inlen)) {
            fprintf(stderr, "Decryption update failed.\n");
            exit(1);
        }
        fwrite(outbuf, 1, outlen, out);
    }

    if (!EVP_DecryptFinal_ex(ctx, outbuf, &outlen)) {
        fprintf(stderr, "Decryption finalization failed. Possibly bad padding or wrong key/IV.\n");
        exit(1);
    }
    fwrite(outbuf, 1, outlen, out);

    EVP_CIPHER_CTX_free(ctx);
    fclose(in);
    fclose(out);
}

/*
* Helper function to decrypt the PT tool file using the aes key shared within the client
*/
void decrypt_aes_PT_tool_file(const char *input_file, const char *output_file) {
    unsigned char aes_key[32], aes_iv[16];
    read_hex_key_iv(AES_CLIENT_KEY, AES_CLIENT_IV, aes_key, aes_iv);

    FILE *in = fopen(input_file, "rb");
    FILE *out = fopen(output_file, "wb");
    if (!in || !out) {
        perror("Error opening input or output file");
        exit(1);
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes_key, aes_iv);

    unsigned char inbuf[1024], outbuf[1040];
    int inlen, outlen;

    while ((inlen = fread(inbuf, 1, sizeof(inbuf), in)) > 0) {
        if (!EVP_DecryptUpdate(ctx, outbuf, &outlen, inbuf, inlen)) {
            fprintf(stderr, "Decryption update failed.\n");
            exit(1);
        }
        fwrite(outbuf, 1, outlen, out);
    }

    if (!EVP_DecryptFinal_ex(ctx, outbuf, &outlen)) {
        fprintf(stderr, "Decryption finalization failed. Possibly bad padding or wrong key/IV.\n");
        exit(1);
    }
    fwrite(outbuf, 1, outlen, out);

    EVP_CIPHER_CTX_free(ctx);
    fclose(in);
    fclose(out);
}

/*
* Function that transforms text from the permissions file into iptables rules
*/
void apply_firewall_rules(const char *permissions_file) {
    FILE *fp = fopen(permissions_file, "rb");
    if (!fp) {
        perror("Failed to open permissions file");
        exit(1);
    }

    char line[256];

    while (fgets(line, sizeof(line), fp)) {

        if (strncmp(line, "ALLOW ", 6) != 0)
            continue;

        /*
        * Tokenize rule after "ALLOW "
        */
        char *tokens[6];
        int count = 0;

        char *ptr = strtok(line + 6, " \t\r\n");

        while (ptr != NULL && count < 6) {
            tokens[count++] = ptr;
            ptr = strtok(NULL, " \t\r\n");
        }

        char command[512];

        /*
        * Format 1: ALLOW <ip>
        * Example:
        * ALLOW 192.168.2.4
        */
        if (count == 1) {

            snprintf(command, sizeof(command),
                     "iptables -A OUTPUT -d %s -j ACCEPT",
                     tokens[0]);

            int result = system(command);

            if (result != 0) {
                fprintf(stderr, "Failed to apply rule: %s\n", command);
            } else {
                printf("[FIREWALL] Rule applied: ALLOW %s (always)\n",
                       tokens[0]);
            }
        }

        /*
        * Format 2:
        * ALLOW <ip> <protocol>
        * Example:
        * ALLOW 192.168.2.4 tcp
        */
        else if (count == 2) {

            snprintf(command, sizeof(command),
                     "iptables -A OUTPUT -d %s -p %s -j ACCEPT",
                     tokens[0], tokens[1]);

            int result = system(command);

            if (result != 0) {
                fprintf(stderr, "Failed to apply rule: %s\n", command);
            } else {
                printf("[FIREWALL] Rule applied: ALLOW %s via protocol %s (always)\n",
                       tokens[0], tokens[1]);
            }
        }

        /*
        * Format 3:
        * ALLOW <ip> <start_time> <stop_time>
        * Example:
        * ALLOW 192.168.2.4 08:00:00 18:00:00
        */
        else if (count == 3) {

	    /*
	    * timestart and timestop options are responsible for the time interval in which the traffic is allowed to make the connection
	    */
            snprintf(command, sizeof(command),
                     "iptables -A OUTPUT -d %s "
                     "-m time --timestart %s --timestop %s -j ACCEPT",
                     tokens[0], tokens[1], tokens[2]);

            int result = system(command);

            if (result != 0) {
                fprintf(stderr, "Failed to apply timed rule: %s\n", command);
            } else {
                printf("[FIREWALL] Rule applied: ALLOW %s during (%s-%s)\n",
                       tokens[0], tokens[1], tokens[2]);
            }
        }

        /*
        * Format 4:
        * ALLOW <ip> <protocol> <min_port> <max_port>
        * Example:
        * ALLOW 192.168.2.4 tcp 1 1024
        */
        else if (count == 4) {

            /*
            * Validate protocol
            */
            if (strcmp(tokens[1], "tcp") != 0) {

                fprintf(stderr,
                        "Invalid protocol for port range rule: %s\n",
                        tokens[1]);
                continue;
            }

            int pmin = atoi(tokens[2]);
            int pmax = atoi(tokens[3]);

            /*
            * Validate port range
            */
            if (pmin < 1 || pmax > 65535 || pmin > pmax) {
                fprintf(stderr,
                        "Invalid port range: %s:%s\n",
                        tokens[2], tokens[3]);
                continue;
            }

            snprintf(command, sizeof(command),
                     "iptables -A OUTPUT -d %s -p %s "
                     "--dport %s:%s -j ACCEPT",
                     tokens[0], tokens[1],
                     tokens[2], tokens[3]);

            int result = system(command);

            if (result != 0) {
                fprintf(stderr, "Failed to apply rule: %s\n", command);
            } else {
                printf("[FIREWALL] Rule applied: ALLOW %s via %s through ports %s-%s (always)\n",
                       tokens[0], tokens[1],
                       tokens[2], tokens[3]);
            }
        }

        /*
        * Format 5:
        * ALLOW <ip> <protocol> <min_port> <max_port> <start> <stop>
        * Example:
        * ALLOW 192.168.2.4 tcp 1 1024 08:00:00 18:00:00
        */
        else if (count == 6) {

            /*
            * Validate protocol
            */
            if (strcmp(tokens[1], "tcp") != 0) {

                fprintf(stderr,
                        "Invalid protocol for timed port rule: %s\n",
                        tokens[1]);
                continue;
            }

            int pmin = atoi(tokens[2]);
            int pmax = atoi(tokens[3]);

            /*
            * Validate port range
            */
            if (pmin < 1 || pmax > 65535 || pmin > pmax) {
                fprintf(stderr,
                        "Invalid port range: %s:%s\n",
                        tokens[2], tokens[3]);
                continue;
            }

	    /*
	    * timestart and timestop options are responsible for the time interval in which the traffic is allowed to make the connection
	    */
            snprintf(command, sizeof(command),
                     "iptables -A OUTPUT -d %s -p %s "
                     "--dport %s:%s "
                     "-m time --timestart %s --timestop %s "
                     "-j ACCEPT",
                     tokens[0], tokens[1],
                     tokens[2], tokens[3],
                     tokens[4], tokens[5]);

            int result = system(command);

            if (result != 0) {
                fprintf(stderr,
                        "Failed to apply timed rule: %s\n",
                        command);
            } else {
                printf("[FIREWALL] Rule applied: ALLOW %s via %s through ports %s-%s during (%s-%s)\n",
                       tokens[0], tokens[1],
                       tokens[2], tokens[3],
                       tokens[4], tokens[5]);
            }
        }


        /*
        * Invalid Format
        */
        else {
            fprintf(stderr, "Invalid rule format: %s\n", line);
        }
    }

    fclose(fp);
}

/* 
* Starting snort as a passive IDS
* Happens inside the child process. For this to happen, the -Q option is not used.
*/
pid_t start_snort_ids(const char *iface)
{
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork() failed for Snort");
        return -1;
    }

    /*
    * Child process
    */
    if (pid == 0) {

        execlp("snort",
               (char *)SNORT_BINARY,
               "--daq-dir",
               "/usr/local/lib/daq_s3/lib/daq",
               "--daq",
               "afpacket",
               "-i",
               iface,
               "-c",
               (char *)SNORT_CONFIG,
               "-R",
               "/etc/snort/rules/local.rules",
               (char *)NULL);

        perror("Failed to execute Snort");
        _exit(EXIT_FAILURE);
    }

    printf("[INFO] Started Snort IDS, PID=%d\n", pid);

    return pid;
}

/*
* Function that starts the nf_logger file.
* This file is responsible for generating the NFLOG alerts from the iptables rules
* Also starts inside the child process
*/
pid_t start_nf_logger(const char *permissions_file)
{
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork() failed for NFLOG logger");
        return -1;
    }

    /*
    * Child process
    */
    if (pid == 0) {

        execl(
            "./nf_logger",
            "nf_logger",
            permissions_file,
            (char *)NULL);

        perror("Failed to execute nf_logger");
        _exit(EXIT_FAILURE);
    }

    printf("[INFO] Started NFLOG policy monitor, PID=%d\n", pid);

    return pid;
}


/*
* Function that is responsible for stopping the snort and nflog processes
*/
static void stop_monitoring_processes(pid_t snort_pid, pid_t nflog_pid)
{
    printf("\n[INFO] Stopping monitoring processes...\n");

    /*
     * Stop NFLOG logger process
     */

    if (nflog_pid > 0) {

        printf("[INFO] Sending SIGTERM to nf_logger (PID=%d)\n",
               nflog_pid);

        if (kill(nflog_pid, SIGTERM) < 0) {

            if (errno == ESRCH) {
                printf("[INFO] nf_logger already exited\n");
            } else {
                perror("[WARNING] kill(nf_logger)");
            }
        }
    }


    /*
     * Stop Snort process
     */

    if (snort_pid > 0) {

        printf("[INFO] Sending SIGTERM to Snort (PID=%d)\n",
               snort_pid);

        if (kill(snort_pid, SIGTERM) < 0) {

            if (errno == ESRCH) {
                printf("[INFO] Snort already exited\n");
            } else {
                perror("[WARNING] kill(Snort)");
            }
        }
    }


    /*
     * Wait for both processes to finish, but don'T wait forever.
     */

    const int max_wait_seconds = 5;

    for (int second = 0;
         second < max_wait_seconds;
         ++second) {

        int snort_done = 1;
        int nflog_done = 1;


        /*
         * Check Snort.
         */

        if (snort_pid > 0) {

            int status;
            pid_t result =
                waitpid(snort_pid, &status, WNOHANG);

            if (result == 0) {
                snort_done = 0;
            }
            else if (result == snort_pid) {

                if (WIFEXITED(status)) {

                    printf(
                        "[INFO] Snort exited normally "
                        "(status=%d)\n",
                        WEXITSTATUS(status));
                }
                else if (WIFSIGNALED(status)) {

                    printf(
                        "[INFO] Snort terminated by signal %d\n",
                        WTERMSIG(status));
                }
            }
            else if (result < 0 && errno == ECHILD) {

                snort_done = 1;
            }
            else if (result < 0) {

                perror("[WARNING] waitpid(Snort)");
                snort_done = 1;
            }
        }


        /*
         * Check nf_logger.
         */

        if (nflog_pid > 0) {

            int status;
            pid_t result =
                waitpid(nflog_pid, &status, WNOHANG);

            if (result == 0) {

                nflog_done = 0;
            }
            else if (result == nflog_pid) {

                if (WIFEXITED(status)) {

                    printf(
                        "[INFO] nf_logger exited normally "
                        "(status=%d)\n",
                        WEXITSTATUS(status));
                }
                else if (WIFSIGNALED(status)) {

                    printf(
                        "[INFO] nf_logger terminated by signal %d\n",
                        WTERMSIG(status));
                }
            }
            else if (result < 0 && errno == ECHILD) {

                nflog_done = 1;
            }
            else if (result < 0) {

                perror("[WARNING] waitpid(nf_logger)");
                nflog_done = 1;
            }
        }


        if (snort_done && nflog_done) {

            printf(
                "[INFO] Monitoring processes stopped\n");

            return;
        }


        sleep(1);
    }


    /*
     * Something did not exit after SIGTERM.
     * Force termination so client_local never hangs here.
     */

    printf(
        "[WARNING] Monitoring process did not exit "
        "within %d seconds\n",
        max_wait_seconds);


    if (snort_pid > 0) {

        if (kill(snort_pid, SIGKILL) == 0) {

            printf(
                "[WARNING] Sent SIGKILL to Snort (PID=%d)\n",
                snort_pid);
        }
    }


    if (nflog_pid > 0) {

        if (kill(nflog_pid, SIGKILL) == 0) {

            printf(
                "[WARNING] Sent SIGKILL to nf_logger (PID=%d)\n",
                nflog_pid);
        }
    }


    /*
     * Reap them.
     */

    if (snort_pid > 0) {

        while (waitpid(snort_pid, NULL, 0) < 0) {

            if (errno == EINTR)
                continue;

            if (errno == ECHILD)
                break;

            perror("[WARNING] waitpid(Snort)");
            break;
        }
    }


    if (nflog_pid > 0) {

        while (waitpid(nflog_pid, NULL, 0) < 0) {

            if (errno == EINTR)
                continue;

            if (errno == ECHILD)
                break;

            perror("[WARNING] waitpid(nf_logger)");
            break;
        }
    }


    printf(
        "[INFO] Forced monitoring-process cleanup completed\n");
}

/*
* Helper function to get the time in seconds at various points for the CPU use calculation
*/
double timeval_to_sec(struct timeval tv) {
    return (double)tv.tv_sec + (double)tv.tv_usec / 1e6;
}

/*
* Helper function to calculate CPU, memory, throughput along with RTT
*/
PerfMetrics calculate_perf_metrics(struct timespec start, struct timespec end, long bytes_transferred) {
    PerfMetrics metrics = {0};

    /* 
    * RTT in seconds
    */
    metrics.rtt_sec = calculate_rtt_sec(start, end);

    /* 
    * CPU usage
    */
    struct rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    double utime_sec = timeval_to_sec(usage.ru_utime);
    double stime_sec = timeval_to_sec(usage.ru_stime);
    metrics.cpu_seconds = utime_sec + stime_sec;

    /* 
    * Memory usage (% of total RAM)
    */
    struct sysinfo sys_info;
    sysinfo(&sys_info);
    long total_ram_kb = sys_info.totalram / 1024;
    long max_rss_kb = usage.ru_maxrss; // in KB
    metrics.mem_percent = (total_ram_kb > 0) ? ((double)max_rss_kb / total_ram_kb) * 100.0 : 0.0;

    /* 
    * Throughput in MB/s
    */
    double duration_sec = metrics.rtt_sec;
    metrics.throughput_MB_s = (duration_sec > 0) ? (bytes_transferred / (1024.0 * 1024.0)) / duration_sec : 0.0;

    return metrics;
}

/*
* Function to display the metrics calculated in calculate_perf_metrics
*/
void log_perf_metrics(const char *phase, PerfMetrics metrics) {
    FILE *f = fopen(PERF_LOG_FILE, "a");
    if (!f) {
        perror("Failed to open performance log file");
        return;
    }

    fprintf(f, "[%s]\n", phase);
    fprintf(f, "  [RTT] %.6f s\n", metrics.rtt_sec);
    fprintf(f, "  [CPU] %.6f s\n", metrics.cpu_seconds);
    fprintf(f, "  [MEM] %.2f%%\n", metrics.mem_percent);
    fprintf(f, "  [THRPT] %.6f MB/s\n\n", metrics.throughput_MB_s);

    fclose(f);
}

/* 
* Helper function to find the network interface that is being used
*/
int get_default_iface(char *iface, size_t size) {
    FILE *f = fopen("/proc/net/route", "r");
    if (!f) return -1;

    char line[256];
    fgets(line, sizeof(line), f); // skip header

    while (fgets(line, sizeof(line), f)) {
        char name[64];
        unsigned long dest;
        if (sscanf(line, "%63s %lx", name, &dest) == 2) {
            if (dest == 0) {  // 0.0.0.0 means default route
                strncpy(iface, name, size - 1);
                iface[size - 1] = '\0';
                fclose(f);
                return 0;
            }
        }
    }
    fclose(f);
    return -1;
}

/*
* Function that calculates the amount of bytes being transfered in network traffic.
* This helps to calculate throughput during penetration tests
*/
unsigned long long get_net_bytes(const char *iface) {
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return 0;

    char line[256];
    unsigned long long rx = 0, tx = 0;

    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, iface)) {
            // Format: <iface>: <rx_bytes> ... <tx_bytes>
            sscanf(line, "%*[^:]: %llu %*u %*u %*u %*u %*u %*u %*u %llu",
                   &rx, &tx);
            break;
        }
    }
    fclose(f);
    return rx + tx;  // total traffic in bytes
}


/* 
* Helper function to compute a SHA-256 hash of two buffers concatenated together
*/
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

/*
* Main function
*/
int main(int argc, char **argv)
{
    if (argc < 8)
    {
        printf("Usage: %s <client.crt> <client.key> <ca.crt> <server_ip> <filepath> <PT_tool_file_hash> <max_runs> [cipher_list] [min_tls] [max_tls]\n", argv[0]);
        return 1;
    }

    pid_t snort_pid = -1;
    pid_t nflog_pid = -1;
    
    //struct timeval start_tool_exec;
    //gettimeofday(&start_tool_exec, NULL);
    //system("iptables -F OUTPUT");

    //system("iptables -P OUTPUT DROP");
    //system("iptables -A OUTPUT -d 127.0.0.1 -j ACCEPT");
    //system("iptables -A OUTPUT -d 192.168.2.3 -j ACCEPT");
    //

    struct timespec start, end;
    clock_gettime(CLOCK_MONOTONIC, &start);

    
    /*
    * TEE Check before anything else
    */
    if (!check_trusted_environment())
    {
        fprintf(stderr, "Not running in a trusted execution environment. Aborting.\n");
        return 1;
    }

    clock_gettime(CLOCK_MONOTONIC, &end);
    // Calculate RTT, CPU, memory, throughput
    PerfMetrics metrics = calculate_perf_metrics(start, end, 0);
    log_perf_metrics("TEE check", metrics);

    //printf("[RTT] TEE check took: %.6f s\n", metrics.rtt_sec);
    //printf("[CPU] CPU time: %.6f s\n", metrics.cpu_seconds);
    //printf("[MEM] Memory usage: %.2f%%\n", metrics.mem_percent);
    //printf("[THRPT] Throughput: %.2f MB/s\n", metrics.throughput_MB_s);


    //long rtt_us = calculate_rtt_us(start, end);
    //printf("[RTT] TEE check took: %ld us\n", rtt_us);


    printf("TEE check passed. Proceeding with secure connection...\n");

    const char *cert_file = argv[1];
    const char *key_file = argv[2];
    const char *ca_file = argv[3];
    const char *server_ip = argv[4];
    const char *tool_file = argv[5];
    const char *expected_hash_hex = argv[6];
    int max_runs = atoi(argv[7]);

    system("iptables -F OUTPUT");

    //system("iptables -P OUTPUT DROP");
    system("iptables -A OUTPUT -d 127.0.0.1 -j ACCEPT");
    system("iptables -A OUTPUT -d 192.168.2.42 -j ACCEPT");
    system("iptables -A OUTPUT -d 192.168.2.4 -j ACCEPT");
    
    unsigned char expected_hash[HASH_SIZE];

    if (strlen(expected_hash_hex) != HASH_SIZE * 2) {
    	fprintf(stderr, "Expected hash must be a %d-character hex string.\n", HASH_SIZE * 2);
    	exit(1);
    }

    /*
    * Convert hex string to binary
    */
    for (int i = 0; i < HASH_SIZE; ++i) {
    	if (sscanf(&expected_hash_hex[i * 2], "%2hhx", &expected_hash[i]) != 1) {
        	fprintf(stderr, "Invalid hex character in expected hash.\n");
        	exit(1);
    	}
    }
    
    /*
    * Optional arguments
    */
    const char *ciphers = argc > 8 ? argv[8] : NULL;
    int min_tls = argc > 9 ? atoi(argv[9]) : 0;
    int max_tls = argc > 10 ? atoi(argv[10]) : 0;

    struct timespec start_local_attestation, end_local_attestation;
    clock_gettime(CLOCK_MONOTONIC, &start_local_attestation);
    
    /*
    * Perform local attestation of the encrypted tool file
    */
    unsigned char file_hash[HASH_SIZE];
    if (!compute_file_sha256(tool_file, file_hash)) {
        fprintf(stderr, "Failed to hash tool file.\n");
        exit(1);
    }

    if (memcmp(file_hash, expected_hash, HASH_SIZE) != 0) {
        fprintf(stderr, "Tool file hash mismatch. Possible tampering. Aborting.\n");
        exit(1);
    }

    /*
    * Verify PT tool signature immediately after hash check
    */
    if (verify_signature(tool_file, SIGNED_PT_TOOL_FILE, CLIENT_PUBLIC_KEY_FILE)) {
        printf("Signature on PT tool file verified successfully.\n");
    } else {
        fprintf(stderr, "Signature verification failed for PT tool file. Aborting.\n");
        exit(1);
    }

    clock_gettime(CLOCK_MONOTONIC, &end_local_attestation);
    PerfMetrics metrics2 = calculate_perf_metrics(start_local_attestation, end_local_attestation, 0);
    log_perf_metrics("Local Attestation", metrics2);

    //printf("[RTT] Local attestation took: %.6f s\n", metrics2.rtt_sec);
    //printf("[CPU] CPU time: %.6f s\n", metrics2.cpu_seconds);
    //printf("[MEM] Memory usage: %.2f%%\n", metrics2.mem_percent);
    //printf("[THRPT] Throughput: %.2f MB/s\n", metrics2.throughput_MB_s);
    //long rtt_us_local_attestation = calculate_rtt_us(start_local_attestation, end_local_attestation);
    //printf("[RTT] Local attestation took: %ld us\n", rtt_us_local_attestation);

    printf("Tool hash validated. Local attestation complete.\n");

    /*
    * Creation of TLS connection
    */
    struct timespec start_TLS, end_TLS;
    clock_gettime(CLOCK_MONOTONIC, &start_TLS);

    init_openssl();
    SSL_CTX *ctx = create_client_context();
    configure_client_context(ctx, cert_file, key_file, ca_file, ciphers, min_tls, max_tls);

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(DEFAULT_PORT);
    inet_pton(AF_INET, server_ip, &addr.sin_addr);

    if (connect(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0)
    {
        perror("Connection failed");
        exit(EXIT_FAILURE);
    }

    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, sock);

    if (SSL_connect(ssl) <= 0)
    {
        ERR_print_errors_fp(stderr);
    }
    else
    {
    	clock_gettime(CLOCK_MONOTONIC, &end_TLS);
	    PerfMetrics metrics3 = calculate_perf_metrics(start_TLS, end_TLS, 0);
	    log_perf_metrics("TLS handshake", metrics3);

        //printf("[RTT] TLS handshake took: %.6f s\n", metrics3.rtt_sec);
        //printf("[CPU] CPU time: %.6f s\n", metrics3.cpu_seconds);
        //printf("[MEM] Memory usage: %.2f%%\n", metrics3.mem_percent);
        //printf("[THRPT] Throughput: %.2f MB/s\n", metrics3.throughput_MB_s);

        //long rtt_us_TLS = calculate_rtt_us(start_TLS, end_TLS);
        //printf("[RTT] TLS handshake took: %ld us\n", rtt_us_TLS);
        printf("TLS handshake succeeded.\n");
        
        /* 
        * Receive the challenge from the server
        */
        unsigned char challenge[CHALLENGE_SIZE] = {0};
        //struct timeval start_read;
	    //gettimeofday(&start_read, NULL);
	    struct timespec start_server_challenge, end_server_challenge;
	    clock_gettime(CLOCK_MONOTONIC, &start_server_challenge);
        int len = SSL_read(ssl, challenge, CHALLENGE_SIZE);
        //log_monitor_data("Received challenge from server.\n", &start_read);
        if (len <= 0) {
            fprintf(stderr, "Failed to read challenge.\n");
        } else if (len != CHALLENGE_SIZE) {
            fprintf(stderr, "Unexpected challenge size.\n");
        } else {
            /*
            * Store challenge silently
            */
	        clock_gettime(CLOCK_MONOTONIC, &end_server_challenge);
	        PerfMetrics metrics4 = calculate_perf_metrics(start_server_challenge, end_server_challenge, len);
	        log_perf_metrics("Receive challenge from server", metrics4);

            //printf("[RTT] Received challenge from server in: %.6f s\n", metrics4.rtt_sec);
            //printf("[CPU] CPU time: %.6f s\n", metrics4.cpu_seconds);
            //printf("[MEM] Memory usage: %.2f%%\n", metrics4.mem_percent);
            //printf("[THRPT] Throughput: %.2f MB/s\n", metrics4.throughput_MB_s);

            //long rtt_us_server_challenge = calculate_rtt_us(start_server_challenge, end_server_challenge);
            //printf("[RTT] Received challenge from server in: %ld us\n", rtt_us_server_challenge);

            printf("Challenge received and securely stored.\n");
             
            /*
             * Compute SHA-256 hash of the client binary
             */
	        unsigned char client_hash[HASH_SIZE];
	        if (!compute_file_sha256(argv[0], client_hash)) {
    		    fprintf(stderr, "Failed to compute hash of client binary.\n");
    		    exit(1);
	        } 

	        /*
	        * Send concatenated hash of TEE_agent hash and the challenge received from the target agent
	        * Hash[CHALLENGE || TEE_agent_HASH]
	        */
	        unsigned char concatenated_hash[HASH_SIZE];
	     
	        if (!compute_combined_sha256(
        	    challenge,
        	    CHALLENGE_SIZE,
        	    client_hash,
        	    HASH_SIZE,
        	    concatenated_hash))
	        {
    		    fprintf(stderr, "Failed to compute combined hash.\n");
    		    exit(1);
	        }  
	     
	        //struct timeval start_write;
	        //gettimeofday(&start_write, NULL);
	        struct timespec start_send_challenge, end_send_challenge;
	        clock_gettime(CLOCK_MONOTONIC, &start_send_challenge);
	        int len_send_challenge = SSL_write(ssl, buffer, sizeof(buffer));
	        clock_gettime(CLOCK_MONOTONIC, &end_send_challenge);
	        PerfMetrics metrics5 = calculate_perf_metrics(start_send_challenge, end_send_challenge, len_send_challenge);
	        log_perf_metrics("Sending challenge and client hash", metrics5);

             //printf("[RTT] Sending client hash and challenge took: %.6f s\n", metrics5.rtt_sec);
             //printf("[CPU] CPU time: %.6f s\n", metrics5.cpu_seconds);
             //printf("[MEM] Memory usage: %.2f%%\n", metrics5.mem_percent);
             //printf("[THRPT] Throughput: %.2f MB/s\n", metrics5.throughput_MB_s);

	        //long rtt_us_send_challenge = calculate_rtt_us(start_send_challenge, end_send_challenge);
	        //printf("[RTT] Sending client hash and challenge took: %ld us\n", rtt_us_send_challenge);
	        //log_monitor_data("Sent challenge + client binary hash to server for verification.\n", &start_write);
    	     
    	    /*
    	     * Receive encrypted permissions file created by target_agent
    	     */
            unsigned char enc_perm_buf[8192];
            //struct timeval start_read2;
	        //gettimeofday(&start_read2, NULL);
	        struct timespec start_encrypted_perm, end_encrypted_perm;
	        clock_gettime(CLOCK_MONOTONIC, &start_encrypted_perm);
            int enc_len = SSL_read(ssl, enc_perm_buf, sizeof(enc_perm_buf));

	        //long rtt_us_encrypted_perm = calculate_rtt_us(start_encrypted_perm, end_encrypted_perm);
	        //printf("[RTT] Received encrypted permissions file in: %ld us\n", rtt_us_encrypted_perm);
            //log_monitor_data("Received encrypted permissions file from server.\n", &start_read2);
            if (enc_len <= 0) {
            	fprintf(stderr, "Failed to receive encrypted permissions file.\n");
            	exit(1);
            }
            clock_gettime(CLOCK_MONOTONIC, &end_encrypted_perm);
            PerfMetrics metrics6 = calculate_perf_metrics(start_encrypted_perm, end_encrypted_perm, enc_len);
	        log_perf_metrics("Receiving encrypted permissions file", metrics6);

            //printf("[RTT] Received encrypted permissions file in: %.6f s\n", metrics6.rtt_sec);
            //printf("[CPU] CPU time: %.6f s\n", metrics6.cpu_seconds);
            //printf("[MEM] Memory usage: %.2f%%\n", metrics6.mem_percent);
            //printf("[THRPT] Throughput: %.2f MB/s\n", metrics6.throughput_MB_s);

            FILE *enc_perm_fp = fopen(ENCRYPTED_PERMISSIONS_FILE, "wb");
            fwrite(enc_perm_buf, 1, enc_len, enc_perm_fp);
            fclose(enc_perm_fp);
            printf("Encrypted permissions file received and saved.\n");

            /*
            * Receive signed permissions file
            */
            unsigned char sig[MAX_SIGNATURE_SIZE];
            //struct timeval start_read3;
	        //gettimeofday(&start_read3, NULL);
	        struct timespec start_signed_perm, end_signed_perm;
	        clock_gettime(CLOCK_MONOTONIC, &start_signed_perm);
            int sig_len = SSL_read(ssl, sig, MAX_SIGNATURE_SIZE);

	        //long rtt_us_signed_perm = calculate_rtt_us(start_signed_perm, end_signed_perm);
	        //printf("[RTT] Received signed permissions file in: %ld us\n", rtt_us_signed_perm);
            //log_monitor_data("Received signed permissions file from server.\n", &start_read3);
            if (sig_len <= 0) {
            	fprintf(stderr, "Failed to receive signed permissions file.\n");
            	exit(1);
            }
	        clock_gettime(CLOCK_MONOTONIC, &end_signed_perm);
            PerfMetrics metrics7 = calculate_perf_metrics(start_signed_perm, end_signed_perm, sig_len);
	        log_perf_metrics("Receiving signed permissions file", metrics7);

            //printf("[RTT] Received signed permissions file in: %.6f s\n", metrics7.rtt_sec);
            //printf("[CPU] CPU time: %.6f s\n", metrics7.cpu_seconds);
            //printf("[MEM] Memory usage: %.2f%%\n", metrics7.mem_percent);
            //printf("[THRPT] Throughput: %.2f MB/s\n", metrics7.throughput_MB_s);

            FILE *sig_fp = fopen(SIGNED_PERMISSIONS_FILE, "wb");
            fwrite(sig, 1, sig_len, sig_fp);
            fclose(sig_fp);
            printf("Signed permissions file received and saved.\n");

            if (verify_signature(ENCRYPTED_PERMISSIONS_FILE, SIGNED_PERMISSIONS_FILE, SERVER_PUBLIC_KEY_FILE)) {
                printf("Signature on permissions verified successfully.\n");
                	
                decrypt_aes_permissions_file(ENCRYPTED_PERMISSIONS_FILE, DECRYPTED_PERMISSIONS_FILE);
            	printf("Permissions file decrypted.\n");
            	
            	if (decrypt_aes_PT_tool_file(tool_file, DECRYPTED_TOOL_FILE), 1) {
    			    printf("Penetration tool decrypted.\n");
    			    chmod(DECRYPTED_TOOL_FILE, 0755);
			        chmod(DECRYPTED_PERMISSIONS_FILE, 0755);

                    /*
			        * Transform permissions from the decrypted file to iptables rules
			        */
    			    apply_firewall_rules(DECRYPTED_PERMISSIONS_FILE);

                    /*
    			    * Determine network interface
    			    */
    			    char iface[64];

			        if (get_default_iface(iface, sizeof(iface)) != 0) {
    				    fprintf(stderr, "Failed to detect default network interface, using eth0\n");
    				    strncpy(iface, "eth0", sizeof(iface));
			        }
			
			        /*
			        * Start the snort process
			        */
			        snort_pid = start_snort_ids(iface);

			        if (snort_pid < 0) {
    				    fprintf(stderr, "[ERROR] Failed to start Snort IDS\n");
    				    exit(EXIT_FAILURE);
			        }
			
			        /*
			        * Start the nf_logger process
			        */
			        nflog_pid = start_nf_logger(
    				    DECRYPTED_PERMISSIONS_FILE);
    
			        if (nflog_pid < 0) {
    				    fprintf(stderr, "[ERROR] Failed to start NFLOG logger\n");

    				    kill(snort_pid, SIGTERM);
    				    waitpid(snort_pid, NULL, 0);
    				
    				    /*
     				    * Don't block forever if Snort doesn't exit.
     				    */
    				    stop_monitoring_processes(snort_pid, -1);

    				    exit(EXIT_FAILURE);
			        }
			
			        int nflog_rule_installed = 0;
    			
    			    /*
    			    * Add the NFLOG rule to iptables in order to redirect its traffic to nf_logger
    			    */
    			    if (system("iptables -A OUTPUT "
           			    "-m conntrack --ctstate NEW "
           			    "-j NFLOG "
           			    "--nflog-prefix \"CLIENT-OUTBOUND\" "
           			    "--nflog-group 1 "
           			    "--nflog-size 256") != 0) {

    					    fprintf(stderr, "[ERROR] Failed to install NFLOG rule\n");
    					
    					    stop_monitoring_processes(snort_pid, nflog_pid);
    					
    					    exit(EXIT_FAILURE);
			        }

    			    nflog_rule_installed = 1;
    			
    			    /* 
    			    * Everything that does not comply with the iptables rules gets dropped by default
    			    */
			        system("iptables -P OUTPUT DROP");

			        for (int run = 0; run < max_runs; ++run) {


    				    printf("Launching decrypted penetration testing tool...\n");
    				    struct timeval start_tool_exec, end_tool_exec;
				        double duration = 0.0;
    				    //gettimeofday(&start_tool_exec, NULL);
    				    //log_monitor_data("PT_TOOL_ENTRY", &start_tool_exec);
				        //struct rusage usage;
				        // Get baseline usage before starting the child
				        struct rusage usage_baseline;
				        getrusage(RUSAGE_CHILDREN, &usage_baseline);
				        double baseline_utime = timeval_to_sec(usage_baseline.ru_utime);
				        double baseline_stime = timeval_to_sec(usage_baseline.ru_stime);
				        
                        /*
				        * Starting PT tool execution process
				        */  
    				    pid_t pid = fork();

                        /*
    				    * Child process
    				    */
    				    if (pid == 0) {
					        
                            /*
					        * Changing the user privileges from root user to tss user in order to execute the PT tool
					        */
					        if (run == 0) {
						        drop_privileges_to_tss();
					        }   

					        /*
                            * Set thread affinity to core 0
                            */
    					    cpu_set_t mask;
    					    CPU_ZERO(&mask);
    					    CPU_SET(0, &mask); // Bind to CPU 0

    					    if (sched_setaffinity(0, sizeof(mask), &mask) != 0) {
        					    perror("[WARNING] Failed to set CPU affinity for PT tool process");
    					    } else {
        					    printf("[INFO] Set CPU affinity of PT tool to core 0\n");
    					    }

        				    execl(DECRYPTED_TOOL_FILE, DECRYPTED_TOOL_FILE, (char *)NULL);
        				    perror("Failed to execute decrypted PT tool");
        				    exit(1);
    				    } else if (pid > 0) {
					        /*
					        * Parent process
					        */      
        				    gettimeofday(&start_tool_exec, NULL);

					        double last_utime = 0.0, last_stime = 0.0;
                            double cpu_integral = 0.0;
                            long max_rss = 0;

					        
					        unsigned long long net_start = get_net_bytes(iface);

    					    while (1) {
    						    int status;
    						    pid_t result = waitpid(pid, &status, WNOHANG);

    						    struct rusage usage;
    						    getrusage(RUSAGE_CHILDREN, &usage);
    						    double current_utime = timeval_to_sec(usage.ru_utime) - baseline_utime;
    						    double current_stime = timeval_to_sec(usage.ru_stime) - baseline_stime;
    						    long current_rss = usage.ru_maxrss;

    						    double delta_cpu = (current_utime + current_stime) - (last_utime + last_stime);
    						    cpu_integral += delta_cpu; // Duration of CPU use calculated as an integral

    						    if (current_rss > max_rss) {
        						    max_rss = current_rss;
    						    }

    						    last_utime = current_utime;
    						    last_stime = current_stime;

    						    if (result == 0) {
        						    sleep(1);
    						    } else {
        						    break;
    						    }
					        }
						
					        unsigned long long net_end = get_net_bytes(iface);
					        unsigned long long net_bytes = net_end - net_start;

    					    gettimeofday(&end_tool_exec, NULL);

    					    /*
                            * Calculate duration
                            */
    					    duration = (end_tool_exec.tv_sec - start_tool_exec.tv_sec) +
               					(end_tool_exec.tv_usec - start_tool_exec.tv_usec) / 1e6;

						
					        /*
                            * Percentage of CPU being used
                            */
					        double cpu_percent = (duration > 0)
    						    ? (cpu_integral / duration) * 100.0
    						    : 0.0;


    						  					
    						
    						
					        struct sysinfo sys_info;
					        sysinfo(&sys_info);
					        long total_ram_kb = sys_info.totalram / 1024;

                            /*
                            * Percentage of memory used
                            */
					        double mem_percent = (total_ram_kb > 0)
    						    ? ((double)max_rss / total_ram_kb) * 100.0
    						    : 0.0;

                            /*
                            * Throughput
                            */
					        double throughput_MB_s = (duration > 0) ?
    						    ((double)net_bytes / (1024.0 * 1024.0)) / duration : 0.0;

    					    printf("Penetration tool execution duration: %.6f seconds\n", duration);
					        printf("CPU time (integrated): %.6f seconds\n", cpu_integral);
					        printf("CPU usage (normalized to 1 core): %.2f%%\n", cpu_percent);
    					    printf("Memory usage: %.2f%%\n", mem_percent);
					        printf("Network throughput: %.6f MB/s (interface: %s)\n",
       						    throughput_MB_s, iface);

    					    /*
                            * Log to CSV file
                            */
    					    FILE *fp = fopen("/tmp/monitor_log.csv", "a");
    					    if (fp == NULL) {
        					    perror("Failed to open monitor_log.csv for writing");
    					    } else {
        					    static int header_written = 0;
        					    if (!header_written) {
            						fseek(fp, 0, SEEK_END);
            						if (ftell(fp) == 0) {
                						fprintf(fp, "tag,cpu_usage,memory_usage,duration,cpu_integral,throughput\n");
            						}
            						header_written = 1;
        					    }

        					
        					    const char *tag = "PT_TOOL_EXECUTION";
        					    fprintf(fp, "%s,%.2f,%.2f,%.6f,%.6f,%.6f\n", tag, cpu_percent, mem_percent, duration, cpu_integral, throughput_MB_s);
        					    fclose(fp);
    					    }
					        //struct timeval end_tool_exec;
    					    printf("Penetration tool execution completed.\n");
    				    } else {
        				    perror("Fork failed");
    				    }
			        }

                    /*
 			        * After the end of the execution of the PT Tool
 			        * Remove NFLOG rule
 			        */

			        if (nflog_rule_installed) {

    				    printf("[INFO] Removing NFLOG iptables rule...\n");

    				    if (system("iptables -D OUTPUT "
               				"-m conntrack --ctstate NEW "
               				"-j NFLOG "
               				"--nflog-prefix \"CLIENT-OUTBOUND\" "
               				"--nflog-group 1 "
               				"--nflog-size 256") != 0) {

        					    fprintf(stderr,
                					"[WARNING] Failed to remove NFLOG rule\n");
    				    }
    				    else {

        				    printf("[INFO] NFLOG rule removed\n");
    				    }

    				    nflog_rule_installed = 0;
			        }
			
			
			        /*
 			        * After removing NFLOG rule from iptables
 			        * Restore OUTPUT policy that existed prior to PT tool execution
 			        */

			        printf("[INFO] Restoring OUTPUT policy...\n");

			        if (system("iptables -P OUTPUT ACCEPT") != 0) {

    				    fprintf(stderr,
            				"[WARNING] Failed to restore OUTPUT policy\n");
			        }
			        else {

    				    printf("[INFO] OUTPUT policy restored to ACCEPT\n");
			        }


			        /*
 			        * After restoring iptables rules to default
 			        * Stop Snort and nf_logger processes
 			        */

			        stop_monitoring_processes(
    				    snort_pid,
    				    nflog_pid);

			        snort_pid = -1;
			        nflog_pid = -1;

            	} else {
                	fprintf(stderr, "Failed to decrypt tool file.\n");
            	}
            } else {
                fprintf(stderr, "Signature verification failed.\n");
            }
        }
    }

    SSL_shutdown(ssl);
    SSL_free(ssl);
    close(sock);
    SSL_CTX_free(ctx);
    cleanup_openssl();
    return 0;
}

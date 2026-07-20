/**
 * crypto.c - String Encryption Module Implementation
 * 
 * Educational security research module for string encryption.
 * Provides XOR and AES-256 encryption using Windows CryptoAPI.
 * 
 * WARNING: This is for educational purposes only.
 */

#include "crypto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Global State
 * ============================================================================ */

static unsigned char g_xor_key = XOR_DEFAULT_KEY;

#ifdef _WIN32
static HCRYPTPROV g_hCryptProv = 0;
static HCRYPTKEY g_hAesKey = 0;
static int g_crypto_initialized = 0;
#else
/* Non-Windows placeholder state */
static int g_crypto_initialized = 0;
#endif

/* ============================================================================
 * Initialization and Cleanup
 * ============================================================================ */

int crypto_init(void)
{
    if (g_crypto_initialized) {
        return 1; /* Already initialized */
    }

#ifdef _WIN32
    /* Initialize Windows CryptoAPI */
    if (!CryptAcquireContext(&g_hCryptProv, NULL, NULL, PROV_RSA_AES, 
                             CRYPT_VERIFYCONTEXT)) {
        DWORD error = GetLastError();
        if (error == NTE_BAD_KEYSET) {
            /* Container doesn't exist, try to create it */
            if (!CryptAcquireContext(&g_hCryptProv, NULL, NULL, PROV_RSA_AES,
                                     CRYPT_VERIFYCONTEXT | CRYPT_NEWKEYSET)) {
                return 0;
            }
        } else {
            return 0;
        }
    }
    
    g_crypto_initialized = 1;
    return 1;
#else
    /* Non-Windows: just mark as initialized for testing */
    g_crypto_initialized = 1;
    return 1;
#endif
}

void crypto_cleanup(void)
{
    if (!g_crypto_initialized) {
        return;
    }

#ifdef _WIN32
    /* Release AES key if created */
    if (g_hAesKey) {
        CryptDestroyKey(g_hAesKey);
        g_hAesKey = 0;
    }
    
    /* Release crypto provider context */
    if (g_hCryptProv) {
        CryptReleaseContext(g_hCryptProv, 0);
        g_hCryptProv = 0;
    }
#endif
    
    g_crypto_initialized = 0;
}

/* ============================================================================
 * XOR Cipher Implementation
 * ============================================================================ */

char* xor_cipher(char* data, int len, unsigned char key)
{
    if (!data || len <= 0) {
        return NULL;
    }
    
    int i;
    for (i = 0; i < len; i++) {
        data[i] ^= key;
    }
    
    return data;
}

unsigned char get_xor_key(void)
{
    return g_xor_key;
}

void set_xor_key(unsigned char key)
{
    g_xor_key = key;
}

/* ============================================================================
 * AES-256 Implementation (Windows CryptoAPI)
 * ============================================================================ */

#ifdef _WIN32

static int aes_set_key(const unsigned char* key, int key_len)
{
    BLOBHEADER blobHeader;
    DWORD keySize;
    
    if (!g_crypto_initialized) {
        return 0;
    }
    
    /* Destroy existing key if any */
    if (g_hAesKey) {
        CryptDestroyKey(g_hAesKey);
        g_hAesKey = 0;
    }
    
    /* Setup blob header for AES key */
    blobHeader.bType = PLAINTEXTKEYBLOB;
    blobHeader.bVersion = CUR_BLOB_VERSION;
    blobHeader.reserved = 0;
    blobHeader.aiKeyAlg = CALG_AES_256;
    
    keySize = key_len;
    
    /* Import the key */
    if (!CryptImportKey(g_hCryptProv, 
                        (BYTE*)&blobHeader, sizeof(BLOBHEADER),
                        0, 0, &g_hAesKey)) {
        return 0;
    }
    
    /* Set the actual key material */
    if (!CryptSetKeyParam(g_hAesKey, KP_KEYVAL, (BYTE*)key, 0)) {
        CryptDestroyKey(g_hAesKey);
        g_hAesKey = 0;
        return 0;
    }
    
    return 1;
}

#endif

int aes_256_encrypt(const char* plaintext, int plaintext_len,
                    const unsigned char* key,
                    unsigned char* out_buffer, int* out_len)
{
    if (!plaintext || !key || !out_buffer || !out_len) {
        return 0;
    }
    
    if (plaintext_len <= 0 || plaintext_len >= MAX_ENCRYPTED_SIZE - 16) {
        return 0;
    }
    
#ifdef _WIN32
    HCRYPTKEY hKey = 0;
    BLOBHEADER blobHeader;
    DWORD blockSize;
    int result = 0;
    
    if (!g_crypto_initialized && !crypto_init()) {
        return 0;
    }
    
    /* Setup blob header for AES-256 key import */
    blobHeader.bType = PLAINTEXTKEYBLOB;
    blobHeader.bVersion = CUR_BLOB_VERSION;
    blobHeader.reserved = 0;
    blobHeader.aiKeyAlg = CALG_AES_256;
    
    /* Copy plaintext to output buffer first */
    memcpy(out_buffer, plaintext, plaintext_len);
    *out_len = plaintext_len;
    
    /* Import the key */
    if (!CryptImportKey(g_hCryptProv,
                        (BYTE*)&blobHeader, sizeof(BLOBHEADER),
                        0, 0, &hKey)) {
        return 0;
    }
    
    /* Set the key value */
    if (!CryptSetKeyParam(hKey, KP_KEYVAL, (BYTE*)key, 0)) {
        CryptDestroyKey(hKey);
        return 0;
    }
    
    /* Set cipher mode to CBC */
    {
        BYTE iv[16] = {0}; /* Zero IV for simplicity */
        if (!CryptSetKeyParam(hKey, KP_IV, iv, 0)) {
            CryptDestroyKey(hKey);
            return 0;
        }
        
        DWORD mode = CRYPT_MODE_CBC;
        if (!CryptSetKeyParam(hKey, KP_MODE, (BYTE*)&mode, 0)) {
            CryptDestroyKey(hKey);
            return 0;
        }
    }
    
    /* Encrypt in place */
    if (CryptEncrypt(hKey, 0, TRUE, 0, out_buffer, (DWORD*)out_len, *out_len + 16)) {
        result = 1;
    }
    
    CryptDestroyKey(hKey);
    return result;
    
#else
    /* Non-Windows placeholder: use XOR as fallback for testing */
    memcpy(out_buffer, plaintext, plaintext_len);
    xor_cipher((char*)out_buffer, plaintext_len, key[0]);
    *out_len = plaintext_len;
    return 1;
#endif
}

int aes_256_decrypt(const unsigned char* ciphertext, int ciphertext_len,
                    const unsigned char* key,
                    char* out_buffer, int* out_len)
{
    if (!ciphertext || !key || !out_buffer || !out_len) {
        return 0;
    }
    
    if (ciphertext_len <= 0 || ciphertext_len >= MAX_ENCRYPTED_SIZE) {
        return 0;
    }
    
#ifdef _WIN32
    HCRYPTKEY hKey = 0;
    BLOBHEADER blobHeader;
    int result = 0;
    
    if (!g_crypto_initialized && !crypto_init()) {
        return 0;
    }
    
    /* Copy ciphertext to output buffer */
    memcpy(out_buffer, ciphertext, ciphertext_len);
    *out_len = ciphertext_len;
    
    /* Setup blob header */
    blobHeader.bType = PLAINTEXTKEYBLOB;
    blobHeader.bVersion = CUR_BLOB_VERSION;
    blobHeader.reserved = 0;
    blobHeader.aiKeyAlg = CALG_AES_256;
    
    /* Import the key */
    if (!CryptImportKey(g_hCryptProv,
                        (BYTE*)&blobHeader, sizeof(BLOBHEADER),
                        0, 0, &hKey)) {
        return 0;
    }
    
    /* Set the key value */
    if (!CryptSetKeyParam(hKey, KP_KEYVAL, (BYTE*)key, 0)) {
        CryptDestroyKey(hKey);
        return 0;
    }
    
    /* Set cipher mode to CBC */
    {
        BYTE iv[16] = {0}; /* Zero IV - must match encryption */
        if (!CryptSetKeyParam(hKey, KP_IV, iv, 0)) {
            CryptDestroyKey(hKey);
            return 0;
        }
        
        DWORD mode = CRYPT_MODE_CBC;
        if (!CryptSetKeyParam(hKey, KP_MODE, (BYTE*)&mode, 0)) {
            CryptDestroyKey(hKey);
            return 0;
        }
    }
    
    /* Decrypt in place */
    if (CryptDecrypt(hKey, 0, TRUE, 0, (BYTE*)out_buffer, (DWORD*)out_len)) {
        result = 1;
    }
    
    CryptDestroyKey(hKey);
    return result;
    
#else
    /* Non-Windows placeholder: use XOR as fallback for testing */
    memcpy(out_buffer, ciphertext, ciphertext_len);
    xor_cipher(out_buffer, ciphertext_len, key[0]);
    *out_len = ciphertext_len;
    return 1;
#endif
}

int generate_aes_key(unsigned char* key)
{
    if (!key) {
        return 0;
    }
    
#ifdef _WIN32
    if (!g_crypto_initialized && !crypto_init()) {
        return 0;
    }
    
    /* Generate random bytes using CryptoAPI */
    if (!CryptGenRandom(g_hCryptProv, AES_256_KEY_SIZE, (BYTE*)key)) {
        return 0;
    }
    return 1;
#else
    /* Non-Windows: use /dev/urandom or rand() for testing */
    FILE* f = fopen("/dev/urandom", "rb");
    if (f) {
        size_t read = fread(key, 1, AES_256_KEY_SIZE, f);
        fclose(f);
        return (read == AES_256_KEY_SIZE) ? 1 : 0;
    }
    
    /* Fallback to rand() - NOT SECURE, only for testing */
    int i;
    for (i = 0; i < AES_256_KEY_SIZE; i++) {
        key[i] = (unsigned char)(rand() % 256);
    }
    return 1;
#endif
}

/* ============================================================================
 * High-Level String Encryption Functions
 * ============================================================================ */

char* encrypt_string(const char* str)
{
    if (!str) {
        return NULL;
    }
    
    int len = (int)strlen(str);
    if (len <= 0 || len >= MAX_ENCRYPTED_SIZE - 1) {
        return NULL;
    }
    
    /* Allocate buffer for encrypted data (+1 for null terminator) */
    char* encrypted = (char*)malloc(len + 1);
    if (!encrypted) {
        return NULL;
    }
    
    /* Copy string to buffer */
    memcpy(encrypted, str, len);
    encrypted[len] = '\0';
    
    /* Apply XOR encryption with current key */
    xor_cipher(encrypted, len, g_xor_key);
    
    return encrypted;
}

char* decrypt_string(char* encrypted, int len)
{
    if (!encrypted || len <= 0) {
        return NULL;
    }
    
    /* Allocate buffer for decrypted data */
    char* decrypted = (char*)malloc(len + 1);
    if (!decrypted) {
        return NULL;
    }
    
    /* Copy encrypted data */
    memcpy(decrypted, encrypted, len);
    decrypted[len] = '\0';
    
    /* Apply XOR decryption (same as encryption for XOR) */
    xor_cipher(decrypted, len, g_xor_key);
    
    return decrypted;
}

/* ============================================================================
 * Secure Memory Operations
 * ============================================================================ */

void secure_free(char* ptr)
{
    if (!ptr) {
        return;
    }
    
    /* Get the allocated size (platform-specific) */
    /* Note: This is a simplified implementation */
    size_t len = strlen(ptr);
    
    /* Zero out the memory before freeing */
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
    
    /* Free the memory */
    free(ptr);
}

/* ============================================================================
 * Example Usage and Test Functions
 * ============================================================================ */

#ifdef CRYPTO_TEST_MAIN
int main(void)
{
    const char* test_string = "Hello, World! This is a secret message.";
    const char* sensitive_url = "https://api.example.com/v1/secret";
    const char* api_key = "sk-1234567890abcdef1234567890abcdef";
    
    unsigned char aes_key[AES_256_KEY_SIZE];
    char* encrypted;
    char* decrypted;
    
    printf("=== String Encryption Module Test ===\n\n");
    
    /* Initialize crypto module */
    if (!crypto_init()) {
        fprintf(stderr, "Failed to initialize crypto module\n");
        return 1;
    }
    printf("[+] Crypto module initialized\n");
    
    /* Test XOR encryption */
    printf("\n--- XOR Encryption Test ---\n");
    printf("Original: %s\n", test_string);
    
    encrypted = encrypt_string(test_string);
    if (encrypted) {
        printf("Encrypted (hex): ");
        int i;
        for (i = 0; i < (int)strlen(encrypted); i++) {
            printf("%02X ", (unsigned char)encrypted[i]);
        }
        printf("\n");
        
        decrypted = decrypt_string(encrypted, (int)strlen(encrypted));
        if (decrypted) {
            printf("Decrypted: %s\n", decrypted);
            printf("Match: %s\n", strcmp(test_string, decrypted) == 0 ? "YES" : "NO");
            secure_free(decrypted);
        }
        secure_free(encrypted);
    }
    
    /* Test custom XOR key */
    printf("\n--- Custom XOR Key Test ---\n");
    set_xor_key(0xAA);
    printf("Using XOR key: 0x%02X\n", get_xor_key());
    
    encrypted = encrypt_string("Custom key test");
    if (encrypted) {
        decrypted = decrypt_string(encrypted, (int)strlen(encrypted));
        if (decrypted) {
            printf("Decrypted: %s\n", decrypted);
            secure_free(decrypted);
        }
        secure_free(encrypted);
    }
    
    /* Test AES-256 encryption */
    printf("\n--- AES-256 Encryption Test ---\n");
    
    /* Generate random key */
    if (generate_aes_key(aes_key)) {
        printf("Generated AES-256 key (first 8 bytes): ");
        int i;
        for (i = 0; i < 8; i++) {
            printf("%02X ", aes_key[i]);
        }
        printf("...\n");
        
        unsigned char ciphertext[MAX_ENCRYPTED_SIZE];
        int ciphertext_len = MAX_ENCRYPTED_SIZE;
        char plaintext_out[MAX_ENCRYPTED_SIZE];
        int plaintext_len;
        
        if (aes_256_encrypt(test_string, (int)strlen(test_string), 
                           aes_key, ciphertext, &ciphertext_len)) {
            printf("Ciphertext length: %d bytes\n", ciphertext_len);
            printf("Ciphertext (hex): ");
            for (i = 0; i < ciphertext_len; i++) {
                printf("%02X ", ciphertext[i]);
            }
            printf("\n");
            
            plaintext_len = MAX_ENCRYPTED_SIZE;
            if (aes_256_decrypt(ciphertext, ciphertext_len, aes_key,
                               plaintext_out, &plaintext_len)) {
                plaintext_out[plaintext_len] = '\0';
                printf("Decrypted: %s\n", plaintext_out);
                printf("Match: %s\n", strcmp(test_string, plaintext_out) == 0 ? "YES" : "NO");
            }
        }
    }
    
    /* Test macros */
    printf("\n--- Macro Usage Test ---\n");
    
    DECL_ENCRYPTED_STRING(enc_url, sensitive_url);
    USE_ENCRYPTED(enc_url, {
        printf("Decrypted URL: %s\n", decrypted);
    });
    
    /* Demonstrate ENCRYPT macro */
    char* enc_api = ENCRYPT(api_key);
    if (enc_api) {
        char* dec_api = decrypt_string(enc_api, (int)strlen(enc_api));
        if (dec_api) {
            printf("Decrypted API Key: %s\n", dec_api);
            secure_free(dec_api);
        }
        secure_free(enc_api);
    }
    
    /* Cleanup */
    crypto_cleanup();
    printf("\n[+] Crypto module cleaned up\n");
    
    printf("\n=== All Tests Completed ===\n");
    return 0;
}
#endif

/**
 * crypto.h - String Encryption Module Header
 * 
 * Educational security research module for string encryption.
 * Provides XOR and AES-256 encryption using Windows CryptoAPI.
 * 
 * WARNING: This is for educational purposes only.
 */

#ifndef CRYPTO_H
#define CRYPTO_H

#ifdef _WIN32
    #define WIN32_LEAN_AND_MEAN
    #include <windows.h>
    #include <wincrypt.h>
#else
    /* Non-Windows placeholder definitions for compilation testing */
    typedef unsigned char BYTE;
    typedef unsigned long DWORD;
    typedef void* HCRYPTPROV;
    typedef void* HCRYPTKEY;
    #define CALG_RC4 0x00006801
    #define CALG_AES_256 0x00006610
    #define PROV_RSA_AES 24
    #define CRYPT_VERIFYCONTEXT 0xF0000000
    #define HP_KEYVAL 2
#endif

#include <stddef.h>

/* ============================================================================
 * Configuration
 * ============================================================================ */

/* Default XOR key (can be customized) */
#ifndef XOR_DEFAULT_KEY
    #define XOR_DEFAULT_KEY 0x5A
#endif

/* AES-256 key size in bytes */
#define AES_256_KEY_SIZE 32

/* Maximum buffer size for encrypted strings */
#define MAX_ENCRYPTED_SIZE 4096

/* ============================================================================
 * Function Declarations
 * ============================================================================ */

/**
 * Initialize the crypto module.
 * Must be called before any encryption/decryption operations.
 * 
 * @return 1 on success, 0 on failure
 */
int crypto_init(void);

/**
 * Cleanup the crypto module.
 * Should be called when done with all crypto operations.
 */
void crypto_cleanup(void);

/**
 * XOR encrypt/decrypt a string.
 * XOR is symmetric - same function for encrypt and decrypt.
 * 
 * @param data Pointer to data buffer
 * @param len Length of data in bytes
 * @param key XOR key byte
 * @return Pointer to decrypted/encrypted data (in-place), or NULL on error
 */
char* xor_cipher(char* data, int len, unsigned char key);

/**
 * AES-256 encrypt a string.
 * 
 * @param plaintext Input plaintext string
 * @param plaintext_len Length of plaintext
 * @param key AES-256 key (32 bytes)
 * @param out_buffer Output buffer for ciphertext
 * @param out_len Pointer to output buffer size (updated with actual ciphertext length)
 * @return 1 on success, 0 on failure
 */
int aes_256_encrypt(const char* plaintext, int plaintext_len, 
                    const unsigned char* key, 
                    unsigned char* out_buffer, int* out_len);

/**
 * AES-256 decrypt a string.
 * 
 * @param ciphertext Input ciphertext buffer
 * @param ciphertext_len Length of ciphertext
 * @param key AES-256 key (32 bytes)
 * @param out_buffer Output buffer for plaintext
 * @param out_len Pointer to output buffer size (updated with actual plaintext length)
 * @return 1 on success, 0 on failure
 */
int aes_256_decrypt(const unsigned char* ciphertext, int ciphertext_len,
                    const unsigned char* key,
                    char* out_buffer, int* out_len);

/**
 * Encrypt a string at runtime using XOR cipher.
 * Returns a newly allocated buffer that must be freed with secure_free().
 * 
 * @param str String to encrypt
 * @return Encrypted string (caller must free), or NULL on error
 */
char* encrypt_string(const char* str);

/**
 * Decrypt a string that was encrypted with encrypt_string().
 * Returns a newly allocated buffer that must be freed with secure_free().
 * 
 * @param encrypted Encrypted string buffer
 * @param len Length of encrypted data
 * @return Decrypted string (caller must free), or NULL on error
 */
char* decrypt_string(char* encrypted, int len);

/**
 * Securely free memory by zeroing it before release.
 * 
 * @param ptr Pointer to memory to free
 */
void secure_free(char* ptr);

/**
 * Generate a random AES-256 key.
 * 
 * @param key Buffer to store key (must be AES_256_KEY_SIZE bytes)
 * @return 1 on success, 0 on failure
 */
int generate_aes_key(unsigned char* key);

/**
 * Get the default XOR key.
 * 
 * @return Default XOR key value
 */
unsigned char get_xor_key(void);

/**
 * Set a custom XOR key.
 * 
 * @param key New XOR key value
 */
void set_xor_key(unsigned char key);

/* ============================================================================
 * Macros for Encrypted Strings
 * ============================================================================ */

/* Macro to define an encrypted string literal */
#define ENCRYPT(str) encrypt_string(str)

/* Macro to declare and initialize an encrypted string variable */
#define DECL_ENCRYPTED_STRING(var_name, str) \
    static char* var_name = NULL; \
    do { if (!var_name) var_name = encrypt_string(str); } while(0)

/* Macro to use an encrypted string (decrypts temporarily) */
#define USE_ENCRYPTED(var_name, block) \
    do { \
        if (var_name) { \
            char* decrypted = decrypt_string(var_name, (int)strlen(var_name)); \
            if (decrypted) { \
                block \
                secure_free(decrypted); \
            } \
        } \
    } while(0)

/* Macro for inline decryption of a string */
#define DECRYPT_INLINE(encrypted_ptr, len) decrypt_string(encrypted_ptr, len)

#endif /* CRYPTO_H */

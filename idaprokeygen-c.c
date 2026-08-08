/*
 * IDA Pro 9.3 Keygen (C version)
 * Windows x86_64 target, uses OpenSSL libcrypto for RSA & SHA256.
 *
 * Compile (MSVC, assuming OpenSSL installed via vcpkg at default path):
 *   cl /O2 /std:c11 idaprokeygen-c.c ^
 *      /I"%VCPKG_ROOT%\installed\x64-windows\include" ^
 *      /link "%VCPKG_ROOT%\installed\x64-windows\lib\libcrypto.lib" ^
 *      /OUT:ida9keygen.exe
 *
 * Compile (MinGW-w64):
 *   gcc -O2 -std=c11 -o ida9keygen.exe idaprokeygen-c.c -lssl -lcrypto
 *
 * If using OpenSSL 3.x and deprecation warnings appear, add:
 *   #define OPENSSL_SUPPRESS_DEPRECATED  before including openssl headers.
 *
 * cmd /c "call `"C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat`" >nul 2>&1 && rc resource.rc && cl /O2 /std:c11 /MT /Feida9patch.exe idaprokeygen-c.c resource.res /I`"C:\Program Files\OpenSSL-Win64\include`" /link `"C:\Program Files\OpenSSL-Win64\lib\VC\x64\MT\libcrypto_static.lib`" user32.lib advapi32.lib ws2_32.lib Crypt32.lib"
 */

#define OPENSSL_SUPPRESS_DEPRECATED

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/evp.h>

/* ------------------------------------------------------------------ */
/*  RSA constants – hex strings encode the bytes AS THEY APPEAR in    */
/*  the binary, i.e. Python reads them with bytes.fromhex() then      */
/*  interprets as a little‑endian integer.                            */
/*  The C helper hex_to_bn_from_le() below reverses the bytes so that */
/*  OpenSSL's big‑endian BN_bin2bn() produces the very same integer.  */
/* ------------------------------------------------------------------ */
#define MODULUS_HEX                                      \
    "edfd42cbf978546e8911225884436c57140525650bcf6ebfe8" \
    "0edbc5fb1de68f4c66c29cb22eb668788afcb0abbb7180445"  \
    "84b810f8970cddf227385f75d5dddd91d4f18937a08aa83b2"  \
    "8c49d12dc92e7505bb38809e91bd0fbd2f2e6ab1d2e33c0c5"  \
    "5d5bddd478ee8bf845fcef3c82b9d2929ecb71f4d1b3db96"   \
    "e3a8e7aaf93"

#define PRIVATE_KEY_HEX                                 \
    "77c86abbb7f3bb134436797b68ff47beb1a5457816608dbfb" \
    "72641814dd464dd640d711d5732d3017a1c4e63d835822f00" \
    "a4eab619a2c4791cf33f9f57f9c2ae4d9eed9981e79ac9b8"  \
    "f8a411f68f25b9f0c05d04d11e22a3a0d8d4672b56a61f15"  \
    "32282ff4e4e74759e832b70e98b9d102d07e9fb9ba8d1581"  \
    "0b144970029874"

/* Public exponent used in decryption (not needed for keygen itself) */
#define RSA_EXPONENT 0x13

/* ------------------------------------------------------------------ */
/*  Signature buffer layout                                           */
/* ------------------------------------------------------------------ */
#define SIG_BUF_SIZE 128
#define SIG_PAD_BYTE 0x42
#define SIG_PAD_LEN 33     /* first 33 bytes = 0x42 */
#define SIG_HASH_OFFSET 33 /* sha256 digest at offset 33 */
#define SHA256_DIGEST_LEN 32

/* ------------------------------------------------------------------ */
/*  Original modulus magic bytes used for patching                     */
/* ------------------------------------------------------------------ */
static const unsigned char ORIG_MAGIC[] = {0xED, 0xFD, 0x42, 0x5C, 0xF9, 0x78};
static const unsigned char PATCH_MAGIC[] = {0xED, 0xFD, 0x42, 0xCB, 0xF9, 0x78};

/* ------------------------------------------------------------------ */
/*  Decompiler add‑ons (11 items, same order as Python)               */
/* ------------------------------------------------------------------ */
static const char *ADDONS[] = {
    "HEXX86", "HEXX64", "HEXARM", "HEXARM64", "HEXMIPS",
    "HEXMIPS64", "HEXPPC", "HEXPPC64", "HEXRV64", "HEXARC", "HEXARC64"};
#define NUM_ADDONS 11

/* ================================================================== */
/*  Helper: parse a hex string whose bytes represent a little‑endian  */
/*  integer (as used throughout the Python reference).  Returns a     */
/*  newly‑allocated BIGNUM, or NULL on failure.                       */
/* ================================================================== */
static BIGNUM *hex_to_bn_from_le(const char *hex)
{
    if (!hex)
        return NULL;
    size_t hex_len = strlen(hex);
    size_t byte_len = hex_len / 2;
    if (byte_len == 0)
        return NULL;

    unsigned char *bytes = (unsigned char *)malloc(byte_len);
    unsigned char *reversed = (unsigned char *)malloc(byte_len);
    if (!bytes || !reversed)
    {
        free(bytes);
        free(reversed);
        return NULL;
    }

    /* Parse hex -> raw bytes */
    for (size_t i = 0; i < byte_len; i++)
    {
        unsigned int v;
        sscanf(hex + 2 * i, "%2x", &v);
        bytes[i] = (unsigned char)v;
    }

    /* Reverse: OpenSSL's BN_bin2bn is big‑endian, Python uses LE */
    for (size_t i = 0; i < byte_len; i++)
        reversed[i] = bytes[byte_len - 1 - i];

    BIGNUM *bn = BN_bin2bn(reversed, (int)byte_len, NULL);

    free(bytes);
    free(reversed);
    return bn;
}

/* ================================================================== */
/*  RSA signing primitive – equivalent to Python encrypt():           */
/*    Python:  pow( int.from_bytes(msg[::-1], 'little'), d, n )       */
/*             .to_bytes(min_len, 'little')                           */
/*    C:       BN_bin2bn(msg, len)  ->  BN_mod_exp  ->  BN_bn2bin       */
/*             -> reverse bytes (to match LE output)                   */
/*  Returns 1 on success.  *out is malloc'd; caller must free().      */
/* ================================================================== */
static int rsa_sign(const unsigned char *msg, size_t msg_len,
                    unsigned char **out, size_t *out_len)
{
    int ok = 0;
    BIGNUM *n = NULL, *d = NULL, *m = NULL, *r = NULL;
    BN_CTX *ctx = NULL;
    unsigned char *be = NULL; /* big‑endian from BN_bn2bin */
    unsigned char *le = NULL; /* little‑endian (reversed)  */

    n = hex_to_bn_from_le(MODULUS_HEX);
    d = hex_to_bn_from_le(PRIVATE_KEY_HEX);
    if (!n || !d)
        goto cleanup;

    /* msg bytes as big‑endian integer – equivalent to Python's
       int.from_bytes(msg[::-1], 'little')  */
    m = BN_bin2bn(msg, (int)msg_len, NULL);
    if (!m)
        goto cleanup;

    ctx = BN_CTX_new();
    r = BN_new();
    if (!ctx || !r)
        goto cleanup;

    /* r = m ^ d  mod n */
    if (!BN_mod_exp(r, m, d, n, ctx))
        goto cleanup;

    /* BN_bn2bin -> big‑endian bytes */
    int be_len = BN_num_bytes(r);
    be = (unsigned char *)malloc(be_len);
    if (!be)
        goto cleanup;
    BN_bn2bin(r, be);

    /* Reverse -> little‑endian (matches Python bigint_to_buf) */
    le = (unsigned char *)malloc(be_len);
    if (!le)
        goto cleanup;
    for (int i = 0; i < be_len; i++)
        le[i] = be[be_len - 1 - i];

    *out = le;
    *out_len = be_len;
    le = NULL; /* transferred to caller */
    ok = 1;

cleanup:
    BN_free(n);
    BN_free(d);
    BN_free(m);
    BN_free(r);
    BN_CTX_free(ctx);
    free(be);
    free(le);
    return ok;
}

/* ================================================================== */
/*  Compute SHA-256 via EVP (works with OpenSSL 1.1 & 3.x).           */
/* ================================================================== */
static int sha256_evp(const unsigned char *data, size_t len,
                      unsigned char digest[SHA256_DIGEST_LEN])
{
    EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
    if (!md_ctx)
        return 0;

    unsigned int dlen = 0;
    int ok = EVP_DigestInit_ex(md_ctx, EVP_sha256(), NULL) && EVP_DigestUpdate(md_ctx, data, len) && EVP_DigestFinal_ex(md_ctx, digest, &dlen);

    EVP_MD_CTX_free(md_ctx);

    if (!ok || dlen != SHA256_DIGEST_LEN)
        return 0;
    return 1;
}

/* ================================================================== */
/*  Build the inner payload JSON (the dict value under "payload").    */
/*  Keys are sorted alphabetically, matching Python's sort_keys=True  */
/*  and separators=(",", ":").  Returns a malloc'd string.             */
/* ================================================================== */
static char *build_payload_json(const char *name, const char *email,
                                const char *owner)
{
    /* 64 KiB is more than enough for this fixed‑shape JSON */
    size_t cap = 65536;
    char *buf = (char *)malloc(cap);
    if (!buf)
        return NULL;
    int pos = 0;

    /* ---- open payload object ---- */
    pos += snprintf(buf + pos, cap - pos,
                    "{\"email\":\"%s\",\"licenses\":[{", email);

    /* ---- add_ons (sorted first) ---- */
    pos += snprintf(buf + pos, cap - pos, "\"add_ons\":[");
    for (int i = 0; i < NUM_ADDONS; i++)
    {
        if (i > 0)
            pos += snprintf(buf + pos, cap - pos, ",");
        pos += snprintf(buf + pos, cap - pos,
                        "{\"code\":\"%s\","
                        "\"end_date\":\"2083-12-31 23:59:59\","
                        "\"id\":\"48-1337-0000-%02d\","
                        "\"owner\":\"48-2137-ACAB-99\","
                        "\"start_date\":\"2024-08-10 00:00:00\"}",
                        ADDONS[i], i + 1);
    }
    pos += snprintf(buf + pos, cap - pos, "],");

    /* ---- remaining license fields (alphabetical after add_ons) ---- */
    pos += snprintf(buf + pos, cap - pos,
                    "\"description\":\"license\","
                    "\"edition_id\":\"ida-pro\","
                    "\"end_date\":\"2083-12-31 23:59:59\","
                    "\"features\":[],"
                    "\"id\":\"48-2137-ACAB-99\","
                    "\"issued_on\":\"2024-08-10 00:00:00\","
                    "\"license_type\":\"named\","
                    "\"owner\":\"%s\","
                    "\"product\":\"IDA\","
                    "\"product_id\":\"IDAPRO\","
                    "\"product_version\":\"9.3\","
                    "\"seats\":1,"
                    "\"start_date\":\"2024-08-10 00:00:00\""
                    "}],"
                    "\"name\":\"%s\"}",
                    owner, name);

    return buf;
}

/* ================================================================== */
/*  Sign the payload (inner JSON) -> uppercase hex signature string.   */
/*  Returns a malloc'd string, or NULL on error.                       */
/* ================================================================== */
static char *sign_payload(const char *payload_json)
{
    /* 1.  Build the exact string that gets hashed -------------------- */
    /* Python:  json.dumps({"payload": payload}, sort_keys=True, ...)  */
    /* ->  {"payload":<inner_json>}                                    */
    size_t wrap_len = strlen(payload_json) + 15; /* 15 covers {"payload":} */
    char *wrap = (char *)malloc(wrap_len + 1);
    if (!wrap)
        return NULL;
    snprintf(wrap, wrap_len + 1, "{\"payload\":%s}", payload_json);

    /* 2.  SHA-256 ---------------------------------------------------- */
    unsigned char digest[SHA256_DIGEST_LEN];
    if (!sha256_evp((const unsigned char *)wrap, strlen(wrap), digest))
    {
        free(wrap);
        return NULL;
    }
    free(wrap);

    /* 3.  Build the 128‑byte signing buffer ------------------------- */
    unsigned char sig_buf[SIG_BUF_SIZE];
    memset(sig_buf, 0, SIG_BUF_SIZE);           /* zero-fill */
    memset(sig_buf, SIG_PAD_BYTE, SIG_PAD_LEN); /* 33 × 0x42 */
    memcpy(sig_buf + SIG_HASH_OFFSET, digest, SHA256_DIGEST_LEN);

    /* 4.  RSA‑sign the buffer --------------------------------------- */
    unsigned char *enc = NULL;
    size_t enc_len = 0;
    if (!rsa_sign(sig_buf, SIG_BUF_SIZE, &enc, &enc_len))
        return NULL;

    /* 5.  Convert binary -> uppercase hex ---------------------------- */
    char *hex = (char *)malloc(enc_len * 2 + 1);
    if (!hex)
    {
        free(enc);
        return NULL;
    }
    for (size_t i = 0; i < enc_len; i++)
        sprintf(hex + 2 * i, "%02X", enc[i]);
    hex[enc_len * 2] = '\0';

    free(enc);
    return hex;
}

/* ================================================================== */
/*  Build the complete license JSON (header + payload + signature).   */
/*  Returns a malloc'd string, or NULL on error.                       */
/* ================================================================== */
static char *build_license_json(const char *name, const char *email,
                                const char *owner)
{
    char *payload = build_payload_json(name, email, owner);
    if (!payload)
        return NULL;

    char *signature = sign_payload(payload);
    if (!signature)
    {
        free(payload);
        return NULL;
    }

    size_t cap = strlen(payload) + strlen(signature) + 128;
    char *out = (char *)malloc(cap);
    if (!out)
    {
        free(payload);
        free(signature);
        return NULL;
    }

    snprintf(out, cap,
             "{\"header\":{\"version\":1},\"payload\":%s,\"signature\":\"%s\"}",
             payload, signature);

    free(payload);
    free(signature);
    return out;
}

/* ================================================================== */
/*  Patch a binary file: replace the original RSA modulus bytes       */
/*  with the patched version (0x5C -> 0xCB at byte offset 3).          */
/*  Searches for ALL occurrences (like Python's str.replace).         */
/* ================================================================== */
static void patch_file(const char *filename)
{
    FILE *f = fopen(filename, "rb");
    if (!f)
    {
        printf("  %s does not exist, skipping\n", filename);
        return;
    }

    /* Get file size */
    fseek(f, 0, SEEK_END);
    long fsize = ftell(f);
    rewind(f);

    unsigned char *data = (unsigned char *)malloc(fsize);
    if (!data)
    {
        printf("  memory allocation failed for %s\n", filename);
        fclose(f);
        return;
    }

    if (fread(data, 1, fsize, f) != (size_t)fsize)
    {
        printf("  failed to read %s\n", filename);
        free(data);
        fclose(f);
        return;
    }
    fclose(f);

    /* Already patched? */
    for (long i = 0; i <= fsize - 6; i++)
    {
        if (memcmp(data + i, PATCH_MAGIC, 6) == 0)
        {
            printf("  %s is already patched, skipping\n", filename);
            free(data);
            return;
        }
    }

    /* Find & patch */
    int count = 0;
    for (long i = 0; i <= fsize - 6; i++)
    {
        if (memcmp(data + i, ORIG_MAGIC, 6) == 0)
        {
            data[i + 3] = 0xCB; /* 0x5C -> 0xCB */
            count++;
        }
    }

    if (count == 0)
    {
        printf("  %s does not contain the original modulus\n", filename);
        free(data);
        return;
    }

    f = fopen(filename, "wb");
    if (!f)
    {
        printf("  cannot open %s for writing\n", filename);
        free(data);
        return;
    }
    fwrite(data, 1, fsize, f);
    fclose(f);
    free(data);

    printf("  patched %s  (%d occurrence(s))\n", filename, count);
}

/* ================================================================== */
/*  main                                                              */
/* ================================================================== */
int main(void)
{
    char name_buf[256] = "user";
    char email_buf[256] = "example@example.com";
    char owner_buf[256] = "user";
    char line[512];

    printf("IDA Pro v9.3 Keygen\n");
    printf("brought to you by auth.lol and feiudfyg\n\n");

    /* ---- collect user input ---- */
    printf("Input name (default: user): ");
    if (fgets(line, sizeof(line), stdin))
    {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0] != '\0')
            strncpy(name_buf, line, sizeof(name_buf) - 1);
    }

    printf("Input email (default: example@example.com): ");
    if (fgets(line, sizeof(line), stdin))
    {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0] != '\0')
            strncpy(email_buf, line, sizeof(email_buf) - 1);
    }

    printf("Input owner (default: user): ");
    if (fgets(line, sizeof(line), stdin))
    {
        size_t len = strlen(line);
        if (len > 0 && line[len - 1] == '\n')
            line[len - 1] = '\0';
        if (line[0] != '\0')
            strncpy(owner_buf, line, sizeof(owner_buf) - 1);
    }

    /* ---- generate license ---- */
    char *license_json = build_license_json(name_buf, email_buf, owner_buf);
    if (!license_json)
    {
        fprintf(stderr, "Error: failed to generate license.\n");
        return 1;
    }

    FILE *outf = fopen("idapro.hexlic", "w");
    if (!outf)
    {
        fprintf(stderr, "Error: cannot write idapro.hexlic\n");
        free(license_json);
        return 1;
    }
    fputs(license_json, outf);
    fclose(outf);
    free(license_json);

    printf("\nLicense file generated.\n");
    printf("To make it work, put it in the folder containing ida.exe\n\n");

    /* ---- optional patching ---- */
    printf("Do you want to patch necessary files?\n");
    printf("Input N to skip if you already patched them, other key to continue: ");

    if (fgets(line, sizeof(line), stdin))
    {
        if (line[0] != 'N' && line[0] != 'n')
        {
#ifdef _WIN32
            patch_file("ida.dll");
            patch_file("ida32.dll");
#elif defined(__linux__)
            patch_file("libida.so");
            patch_file("libida32.so");
#elif defined(__APPLE__) && defined(__MACH__)
            patch_file("libida.dylib");
            patch_file("libida32.dylib");
#else
            printf("Unknown platform, skipping patch.\n");
#endif
            printf("Patch done.\n");
        }
    }

    printf("\nDone, press enter to exit...\n");
    getchar(); /* wait for enter */

    return 0;
}

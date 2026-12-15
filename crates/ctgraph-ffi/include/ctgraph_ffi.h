#ifndef CTGRAPH_FFI_H
#define CTGRAPH_FFI_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

void ctgraph_free_string(char *ptr);
char *ctgraph_generate_keypair_json(const char *key_id, bool include_rsa4096);
char *ctgraph_inspect_json(const char *container_path, const char *trusted_public_json);
char *ctgraph_create_json(
    const char *output_path,
    const char *files_json,
    const char *recipient_public_json,
    const char *signer_private_json,
    uint8_t cipher_id
);
char *ctgraph_recover_json(
    const char *container_path,
    const char *output_dir,
    const char *private_key_json,
    const char *trusted_signer_json
);
char *ctgraph_rotate_json(
    const char *container_path,
    const char *journal_path,
    const char *recipient_public_json,
    const char *signer_private_json
);
char *ctgraph_verify_authenticity_json(
    const char *container_path,
    const char *registry_path,
    const char *trusted_public_json,
    const char *quarantine_dir
);

#ifdef __cplusplus
}
#endif

#endif

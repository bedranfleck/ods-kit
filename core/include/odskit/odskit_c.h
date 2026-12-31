#ifndef ODSKIT_C_H
#define ODSKIT_C_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct odskit_engine_t odskit_engine_t;

typedef struct {
    const char* app_id;
    const char* key_id;                /* Server HPKE recipient kid, e.g. "k1" */
    const uint8_t* server_public_key;  /* 32-byte raw X25519 public key */
    const char* sdk_version;           /* Optional, defaults to "0.1.0" */
} odskit_config_t;

typedef struct {
    const char* os_type;
    const char* os_version;
    const char* device_model;
    uint32_t cpu_cores;
    uint32_t ram_mb_bucket;
    uint32_t storage_gb_bucket;
    uint32_t screen_width;
    uint32_t screen_height;
    uint32_t refresh_hz;
    const char* gpu_renderer;
    int32_t timezone_offset_min;
    const char* locale;
} odskit_hardware_t;

typedef struct {
    const char* keychain_or_blockstore_id;
    const char* drm_device_id;
    const char* vendor_id;
} odskit_anchors_t;

odskit_engine_t* odskit_engine_create(const odskit_config_t* cfg);
void odskit_engine_destroy(odskit_engine_t* engine);

void odskit_engine_set_hardware(odskit_engine_t* engine, const odskit_hardware_t* hw);
void odskit_engine_set_anchors(odskit_engine_t* engine, const odskit_anchors_t* anchors);
void odskit_engine_set_platform_flags(odskit_engine_t* engine, uint64_t extra_flags);
void odskit_engine_set_context(
    odskit_engine_t* engine,
    bool voice_call_active,
    bool screen_captured
);
void odskit_engine_record_app_switch(odskit_engine_t* engine);

/* phase: 0=Down, 1=Move, 2=Up, 3=Cancel */
void odskit_engine_push_touch(
    odskit_engine_t* engine,
    int32_t pointer_id,
    uint8_t phase,
    float x,
    float y,
    float pressure,
    float major_axis,
    float minor_axis,
    uint64_t timestamp_us
);

void odskit_engine_push_imu(
    odskit_engine_t* engine,
    float ax,
    float ay,
    float az,
    float gx,
    float gy,
    float gz,
    uint64_t timestamp_us
);

/* char_class: 0=Alpha,1=Digit,2=Symbol,3=Backspace,4=Enter,5=Other */
/* provenance: 0=Typed,1=Paste,2=Autofill,3=Programmatic */
void odskit_engine_push_key(
    odskit_engine_t* engine,
    uint8_t char_class,
    uint8_t provenance,
    bool sensitive_field,
    uint64_t down_timestamp_us,
    uint64_t up_timestamp_us
);

void odskit_engine_set_probe_challenge(
    odskit_engine_t* engine,
    const char* challenge_id,
    const char* nonce,
    uint64_t probe_mask
);

/* Returns newly heap-allocated NUL-terminated BASE64URL_NOPAD string; free with odskit_string_free(). */
char* odskit_engine_collect_and_seal(
    odskit_engine_t* engine,
    const char* action,
    const char* attest_provider,
    const char* attest_key_id,
    uint64_t now_unix_ms
);

void odskit_string_free(char* str);

#ifdef __cplusplus
}
#endif

#endif /* ODSKIT_C_H */

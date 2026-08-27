// SPDX-License-Identifier: MIT
// Copyright (c) 2026 EoS Project

/**
 * @file test_image_verify_bypass.c
 * @brief Regression test for the CRC32 signed-boot bypass in image_verify.c
 *
 * The Ed25519 signature only covers hdr->hash. If a signed image were allowed to
 * fall back to CRC32 for integrity, an attacker could clear
 * EOS_IMG_FLAG_HASH_SHA256, swap the payload, forge a 4-byte CRC to match the
 * first four bytes of the (still-signed) hash, and boot arbitrary code while the
 * signature stays valid. This test mounts exactly that attack and asserts the
 * bootloader rejects it when built with EBLDR_REQUIRE_SIGNATURES, and that a
 * correctly SHA-256-flagged image still verifies.
 *
 * Uses the same eos_hal_init(&sim_ops) flash-mock harness as test_image_verify.c
 * and links eboot_core.
 */

#include "eos_image.h"
#include "eos_crypto_boot.h"
#include "eos_hal.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SIM_FLASH_SIZE (256 * 1024)
static uint8_t sim_flash[SIM_FLASH_SIZE];

static int sim_flash_read(uint32_t addr, void *buf, size_t len) {
    if (addr + len > SIM_FLASH_SIZE) return EOS_ERR_FLASH;
    memcpy(buf, &sim_flash[addr], len);
    return EOS_OK;
}
static int sim_flash_write(uint32_t addr, const void *buf, size_t len) {
    if (addr + len > SIM_FLASH_SIZE) return EOS_ERR_FLASH;
    memcpy(&sim_flash[addr], buf, len);
    return EOS_OK;
}
static int sim_flash_erase(uint32_t addr, size_t len) {
    if (addr + len > SIM_FLASH_SIZE) return EOS_ERR_FLASH;
    memset(&sim_flash[addr], 0xFF, len);
    return EOS_OK;
}
static uint32_t sim_tick = 0;
static uint32_t sim_get_tick(void) { return sim_tick++; }
static void sim_noop(void) {}
static void sim_noop_u32(uint32_t x) { (void)x; }
static void sim_jump(uint32_t addr) { (void)addr; }
static eos_reset_reason_t sim_reset_reason(void) { return EOS_RESET_POWER_ON; }
static bool sim_recovery_pin(void) { return false; }
static void sim_system_reset(void) {}

static const eos_board_ops_t sim_ops = {
    .flash_base            = 0,
    .flash_size            = SIM_FLASH_SIZE,
    .slot_a_addr           = 0x4000,
    .slot_a_size           = 0x8000,
    .slot_b_addr           = 0xC000,
    .slot_b_size           = 0x8000,
    .bootctl_addr          = 0,
    .bootctl_backup_addr   = 0x1000,
    .log_addr              = 0x2000,
    .flash_read            = sim_flash_read,
    .flash_write           = sim_flash_write,
    .flash_erase           = sim_flash_erase,
    .watchdog_init         = sim_noop_u32,
    .watchdog_feed         = sim_noop,
    .get_reset_reason      = sim_reset_reason,
    .system_reset          = sim_system_reset,
    .recovery_pin_asserted = sim_recovery_pin,
    .jump                  = sim_jump,
    .get_tick_ms           = sim_get_tick,
    .disable_interrupts    = sim_noop,
    .enable_interrupts     = sim_noop,
    .deinit_peripherals    = sim_noop,
};

#define ASSERT(cond) do { \
    if (!(cond)) { printf("[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond); exit(1); } \
} while (0)

#define POLY 0xEDB88320u
/* Force crc32 of the final 4 bytes of buf[0..n) to equal `target`. */
static void forge_crc(uint8_t *buf, size_t n, uint32_t target) {
    uint32_t c = 0xFFFFFFFF;
    for (size_t i = 0; i < n - 4; i++) {
        c ^= buf[i];
        for (int j = 0; j < 8; j++) c = (c & 1) ? (c >> 1) ^ POLY : c >> 1;
    }
    uint32_t reg = ~target;
    for (int i = 0; i < 32; i++)
        reg = (reg & 0x80000000u) ? ((reg ^ POLY) << 1) | 1u : reg << 1;
    uint32_t patch = reg ^ c;
    for (int i = 0; i < 4; i++) { buf[n - 4 + i] = (uint8_t)(patch & 0xFF); patch >>= 8; }
}

static const uint32_t BASE = 0x4000;

int main(void) {
    memset(sim_flash, 0xFF, sizeof(sim_flash));
    eos_hal_init(&sim_ops);

    eos_image_header_t h;
    const uint32_t hs = sizeof(h);

    /* --- 1. A legitimately signed image (SHA flag + real hash) verifies. --- */
    memset(&h, 0, sizeof(h));
    h.magic = EOS_IMG_MAGIC;
    h.hdr_version = EOS_IMAGE_HDR_VERSION;
    h.hdr_size = (uint16_t)hs;
    h.image_size = 64;

    uint8_t good[64];
    for (int i = 0; i < 64; i++) good[i] = (uint8_t)i;
    memcpy(&sim_flash[BASE + hs], good, 64);

    eos_sha256_ctx_t c;
    eos_sha256_init(&c);
    eos_sha256_update(&c, good, 64);
    eos_sha256_final(&c, h.hash);
    h.flags = EOS_IMG_FLAG_HASH_SHA256;
    memcpy(&sim_flash[BASE], &h, sizeof(h));
    ASSERT(eos_image_verify_integrity(&h, BASE) == EOS_OK);
    printf("[PASS] legitimately SHA-256-signed image verifies\n");

    /* --- 2. The bypass: swap payload, clear SHA flag, forge CRC, keep hash. --- */
    uint8_t evil[64];
    for (int i = 0; i < 64; i++) evil[i] = 0xAA;
    uint32_t target;
    memcpy(&target, h.hash, 4);          /* CRC path compares first 4 bytes of hash */
    forge_crc(evil, 64, target);
    memcpy(&sim_flash[BASE + hs], evil, 64);
    h.flags &= ~EOS_IMG_FLAG_HASH_SHA256;    /* attacker flips one bit */
    memcpy(&sim_flash[BASE], &h, sizeof(h));  /* hash[] + signature[] untouched */

    int rc = eos_image_verify_integrity(&h, BASE);
#ifdef EBLDR_REQUIRE_SIGNATURES
    ASSERT(rc != EOS_OK);   /* CRC32 fallback must be refused when signatures required */
    printf("[PASS] tampered image with forged CRC is REJECTED (rc=%d)\n", rc);
#else
    ASSERT(rc == EOS_OK);   /* unsigned/dev builds intentionally allow the CRC path */
    printf("[PASS] (unsigned build) CRC path accepts forged CRC as designed (rc=%d)\n", rc);
#endif

    printf("=== ALL IMAGE-VERIFY BYPASS TESTS PASSED ===\n");
    return 0;
}

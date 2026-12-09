#pragma once

#define DEVICE_NAME "RMX3630"

// The stages are injected into the eMMC card-initialization path in
// mmc_core.c (mmc_init_card_stage1/stage2, mmc_switch, mmc_hs200_tune_cmd).
// platform_init() selects UFS on this device and skips emmc_init(), so this
// code is never executed.  The whole dead window spans 0x2E364-0x2EC28; the
// eMMC RPMB code starts after 0x2EC28, so keep the payloads below that
// boundary.  Also avoid the zero-filled area near 0xFDBFBC: it is a live
// zero-initialized data array used during early boot.
//
// lock-spoof layout: stage1 is disabled (the stock platform_init() call is
// left untouched) so the combined spoof + log-dump stage2 can use the space.
// stage2 starts at 0x2E368, not 0x2E364: the linker aligns .text to 8 bytes,
// so an unaligned base would shift the payload by 4 bytes relative to the
// pivot target and jump into the middle of stage2's first instruction.
#define STAGE1_BASE 0xFFFF000050F2E364
#define STAGE2_BASE 0xFFFF000050F2E368
#define STAGE3_BASE 0xFFFF000050F2EB00

#define PLATFORM_INIT_ADDR           0xFFFF000050F02718
#define NOTIFY_ENTER_FASTBOOT_ADDR   0xFFFF000050F061FC
#define NOTIFY_BOOT_LINUX_ADDR       0xFFFF000050F0DE04

// LK's persistent environment lives on the 'para' partition.  env_init()
// is called from platform_init(), so both are usable by the time the
// fastboot stage runs.
#define GET_ENV_ADDR                 0xFFFF000050F37CAC
#define SET_ENV_ADDR                 0xFFFF000050F37D68

// Real lock-state getter, called through the b.w thunk at
// 0xFFFF000050F326AC.  Stage3 is injected as a b (not a bl) at the
// getter entry so the original caller's x30 is preserved; when no
// spoof is active it continues at LOCK_STATE_CONT_ADDR.
#define LOCK_STATE_GETTER_ADDR       0xFFFF000050F82AE0
#define LOCK_STATE_CONT_ADDR         0xFFFF000050F82AE4

// Persistent environment key used by 'oem bldr_spoof'.
#define BLDR_SPOOF_ENV               "fenrir_bldr_spoof"

#define PRINTF_ADDR                  0xFFFF000050F6C04C
// Video console printf (formats to a stack buffer, then draws each character
// through the video console).  This is the function the stock fastboot entry
// uses to paint the on-screen banner.
#define VIDEO_PRINTF_ADDR            0xFFFF000050F400C8

#define FASTBOOT_OKAY_ADDR           0xFFFF000050F05B14
#define FASTBOOT_FAIL_ADDR           0xFFFF000050F05ADC
#define FASTBOOT_INFO_ADDR           0xFFFF000050F05A3C
#define FASTBOOT_REGISTER_ADDR       0xFFFF000050F05768
#define FASTBOOT_PUBLISH_ADDR        0xFFFF000050F0582C

// fastboot_info() loads the transport ops pointer from this global and calls
// the bulk-IN writer stored at +0x30 with (buffer, length, timeout_ms).  The
// same writer lets our upload handler stream a large blob back to the host in
// one DATA transfer instead of going through 64-byte INFO responses.
#define FASTBOOT_TRANSPORT_PTR_ADDR  0xFFFF0000510120C0
#define FASTBOOT_TRANSPORT_WRITE_OFF 0x30

// Reserved DRAM windows reported by the preloader/LK memory map.
//  - log_store: preloader + LK text log store, 20-byte records, 256 KiB.
//  - pstore:    ramoops (kernel console/pmsg), 896 KiB.  LK leaves it
//               unmapped, so it is read back through the `expdb` partition.
#define LOG_STORE_SIZE               0x40000U

// Runtime getters for the preloader log store (the same helpers used by the
// stock `oem dump_pllk_log` handler): one returns the header pointer, the
// other the 20-byte record buffer pointer.  Their results are already valid
// kernel VAs, so they do not depend on guessing the linear map.
#define PL_LOG_HDR_ADDR              0xFFFF000050F18518
#define PL_LOG_DATA_ADDR             0xFFFF000050F18524

// LK partition layer.  The stock KEDUMP code uses the same pair to read the
// `expdb` partition at boot: get_by_name() returns a refcounted handle,
// read(handle, buf, offset, len) reads from the start of the partition.
#define PARTITION_OPEN_ADDR          0xFFFF000050F69B84
#define PARTITION_READ_ADDR          0xFFFF000050F69C10
#define PARTITION_CLOSE_ADDR         0xFFFF000050F69B14

// LK heap.  memalign(alignment, size) / free(), as used by fastboot_info().
#define MEMALIGN_ADDR                0xFFFF000050F6ACC8
#define FREE_ADDR                    0xFFFF000050F6ADB8

// The preloader/KEDUMP copy of the ramoops image inside `expdb`: the console
// and pmsg records live at offset 0x3000, 0xE0000 bytes in total.  KEDUMP
// validates a CRC32 (same polynomial as zlib.crc32) stored at 0xE3000.
#define EXPDB_PSTORE_OFFSET          0x3000U
#define EXPDB_PSTORE_SIZE            0xE0000U
#define EXPDB_PSTORE_CRC_OFFSET      0xE3000U

// Used by the stage3 set_pte_rwx demo (currently disabled).  Both addresses
// are identical in lk_a and lk_b:
//  - paddr_to_kvaddr() walks LK's virtual-memory region list.
//  - kernel_aspace is the statically allocated vmm_aspace_t; the payload's
//    get_kernel_aspace() casts this address directly to vmm_aspace_t*, and
//    arch_aspace lives at +0x58, matching the payload's struct layout.
#define PADDR_TO_KVADDR_ADDR         0xFFFF000050F68E7C
#define KERNEL_ASPACE_ADDR           0xFFFF000051041660

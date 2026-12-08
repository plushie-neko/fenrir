#pragma once

#define DEVICE_NAME "RMX3630"

// The stages are injected into the eMMC card-initialization path in
// mmc_core.c (mmc_init_card_stage1/stage2, mmc_switch, mmc_hs200_tune_cmd).
// platform_init() selects UFS on this device and skips emmc_init(), so this
// code is never executed.  Keep the stages below 0x2EBD0: the eMMC RPMB code
// starts shortly afterwards and mmc_set_part_config() calls back into the
// overwritten functions.  Also avoid the zero-filled area near 0xFDBFBC: it
// is a live zero-initialized data array used during early boot.
#define STAGE1_BASE 0xFFFF000050F2E380
#define STAGE2_BASE 0xFFFF000050F2E600
#define STAGE3_BASE 0xFFFF000050F2E940

#define PLATFORM_INIT_ADDR           0xFFFF000050F02718
#define NOTIFY_ENTER_FASTBOOT_ADDR   0xFFFF000050F061FC
#define NOTIFY_BOOT_LINUX_ADDR       0xFFFF000050F0DE04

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

// Used by the stage3 set_pte_rwx demo (currently disabled).  Both addresses
// are identical in lk_a and lk_b:
//  - paddr_to_kvaddr() walks LK's virtual-memory region list.
//  - kernel_aspace is the statically allocated vmm_aspace_t; the payload's
//    get_kernel_aspace() casts this address directly to vmm_aspace_t*, and
//    arch_aspace lives at +0x58, matching the payload's struct layout.
#define PADDR_TO_KVADDR_ADDR         0xFFFF000050F68E7C
#define KERNEL_ASPACE_ADDR           0xFFFF000051041660

#pragma once

#define DEVICE_NAME "RMX3630"

// The stages are injected into the eMMC card-initialization path in
// mmc_core.c (mmc_init_card_stage1/stage2, mmc_switch, mmc_hs200_tune_cmd).
// platform_init() selects UFS on this device and skips emmc_init(), so this
// code is never executed.  Keep the stages below 0x2EBD0: the eMMC RPMB code
// starts shortly afterwards and mmc_set_part_config() calls back into the
// overwritten functions.  Also avoid the zero-filled area near 0xFDBFBC: it
// is a live zero-initialized data array used during early boot.
#define STAGE1_BASE 0xFFFF000050F2E3C0
#define STAGE2_BASE 0xFFFF000050F2E640
#define STAGE3_BASE 0xFFFF000050F2E960

#define PLATFORM_INIT_ADDR           0xFFFF000050F02718
#define NOTIFY_ENTER_FASTBOOT_ADDR   0xFFFF000050F061FC
#define NOTIFY_BOOT_LINUX_ADDR       0xFFFF000050F0DE04

#define PRINTF_ADDR                  0xFFFF000050F6C04C
// No separate video_printf was located yet; UART output is fine for the demo.
#define VIDEO_PRINTF_ADDR            0xFFFF000050F6C04C

#define FASTBOOT_OKAY_ADDR           0xFFFF000050F05B14
#define FASTBOOT_FAIL_ADDR           0xFFFF000050F05ADC
#define FASTBOOT_INFO_ADDR           0xFFFF000050F05A3C
#define FASTBOOT_REGISTER_ADDR       0xFFFF000050F05768
#define FASTBOOT_PUBLISH_ADDR        0xFFFF000050F0582C

// Not used by the default stages (the stage3 set_pte_rwx demo is disabled).
// TODO: locate the real paddr_to_kvaddr()/kernel_aspace for runtime memory
// patching once the MMU fault in the payload framework is resolved.
#define PADDR_TO_KVADDR_ADDR         0x0000000000000000
#define KERNEL_ASPACE_ADDR           0x0000000000000000

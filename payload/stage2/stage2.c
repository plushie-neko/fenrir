#include "fastboot.h"
#include "debug.h"
#include "common.h"
#include "device_config.h"
#include "string.h"

static int is_spoofing_enabled(void) {
    const char *val = get_env(BLDR_SPOOF_ENV);
    return val && val[0] == '1' && val[1] == '\0';
}

static void publish_spoofing(void) {
    fastboot_publish("is-spoofing", (char *)(is_spoofing_enabled() ? "1" : "0"));
}

void cmd_bldr_spoof(const char *arg, void *data, unsigned int sz) {
    const char *option = arg;
    int status = is_spoofing_enabled();
    int target = -1;

    (void)data;
    (void)sz;

    while (*option == ' ')
        option++;

    if (strcmp(option, "on") == 0)
        target = 1;
    else if (strcmp(option, "off") == 0)
        target = 0;

    if (target != -1) {
        if (status != target) {
            if (set_env(BLDR_SPOOF_ENV, target ? "1" : "0") != 0) {
                fastboot_fail("Failed to write the spoof setting.");
                return;
            }

            fastboot_info(target ?
                "Bootloader spoofing is enabled." :
                "Bootloader spoofing is disabled.");
            fastboot_info("Reboot required.");

            if (target)
                fastboot_info("WARNING: stock ROM bootloops when spoofing is enabled.");
        } else {
            fastboot_info(target ?
                "Bootloader spoofing is enabled." :
                "Bootloader spoofing is disabled.");
        }

        publish_spoofing();
        fastboot_okay("");
        return;
    }

    if (strcmp(option, "status") == 0) {
        fastboot_info(status ?
            "Bootloader spoofing is enabled." :
            "Bootloader spoofing is disabled.");
        fastboot_info(status ?
            "Device reports as locked." :
            "Device reports as unlocked.");
        publish_spoofing();
        fastboot_okay("");
        return;
    }

    fastboot_info("Usage: fastboot oem bldr_spoof <on|off|status>");
    fastboot_fail("Invalid argument.");
}

void cmd_r0rt1z2(const char *arg, void *data, unsigned int sz) {
    video_printf("r0rt1z2 was here...\n");
    fastboot_info("pwned by r0rt1z2");
    fastboot_okay("");
}

__attribute__((section(".text.main"))) void main(void) {
    // This payload executes right before LK notifies the system to enter
    // fastboot mode. This is the perfect spot to register custom fastboot
    // commands that will be available during the fastboot session.
    fastboot_register("oem r0rt1z2", cmd_r0rt1z2, true, false);
    fastboot_register("oem bldr_spoof", cmd_bldr_spoof, true, false);
    publish_spoofing();
    notify_enter_fastboot();
}

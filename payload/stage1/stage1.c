#include "common.h"
#include "debug.h"

__attribute__((section(".text.main"))) int main(void) {
    // This payload executes before LK calls platform_init(), which handles
    // the initialization of platform-specific hardware components. This is
    // one of the earliest points where we can execute custom code during
    // the boot process.
    //
    // Do not print here: UART is not guaranteed to be initialized until
    // platform_init() has run.  Calling printf() this early can hang the
    // bootloader before either Android or fastboot can start.  (Printing was
    // dropped on lock-spoof to make room for the log-dump handler; stage2
    // still runs before fastboot.)
    platform_init();

    // The caller expects this function to return an integer value.
    return 0;
}
#pragma once

#include "common.h"
#include "device_config.h"

int printf(const char *format, ...);

// Video console counterpart of printf(); the stock fastboot entry uses it to
// paint the on-screen banner.  Keep it inline so stages that never call it do
// not link a second copy of the wrapper.
static inline int video_printf(const char *format, ...) {
    return ((int (*)(const char *, ...))VIDEO_PRINTF_ADDR)(format);
}
